use crate::error::{OrchError, Result};
use crate::model::{NodeRecord, NodeState, VolumeKind, VolumeMountRequest};
use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;

#[derive(Debug, Clone)]
pub struct PlacementRequest<'a> {
    pub sandbox_id: &'a str,
    pub rsandbox_id: Option<&'a str>,
    pub image: &'a str,
    pub expected_image_digest: Option<&'a str>,
    pub node_selector: &'a BTreeMap<String, String>,
    pub mounts: &'a [VolumeMountRequest],
    pub require_linux_exec: bool,
    pub require_cgroup_v2: bool,
    pub required_cgroup_controllers: &'a [&'static str],
    pub preferred_node: Option<&'a str>,
    pub soft_preferred_node: Option<&'a str>,
    pub exclude_node: Option<&'a str>,
}

/// Capability-aware, locality-optimized cluster scheduler.
pub struct Scheduler;

impl Scheduler {
    pub fn select_node<'a>(
        nodes: &'a BTreeMap<String, NodeRecord>,
        req: &PlacementRequest<'_>,
    ) -> Result<&'a NodeRecord> {
        Self::select_node_inner(nodes, |n| n.active_sandboxes, req)
    }

    pub fn select_node_with_active_counts<'a, K>(
        nodes: &'a BTreeMap<String, NodeRecord>,
        live_counts: &HashMap<K, usize>,
        req: &PlacementRequest<'_>,
    ) -> Result<&'a NodeRecord>
    where
        K: Borrow<str> + Eq + Hash,
    {
        Self::select_node_inner(
            nodes,
            |n| live_counts.get(n.node_id.as_str()).copied().unwrap_or(0),
            req,
        )
    }

    fn select_node_inner<'a>(
        nodes: &'a BTreeMap<String, NodeRecord>,
        active_of: impl Fn(&NodeRecord) -> usize,
        req: &PlacementRequest<'_>,
    ) -> Result<&'a NodeRecord> {
        // Fast-path O(1) lookup before allocating dataset lists when caller pinned preferred_node.
        if let Some(pref) = req.preferred_node {
            if let Some(node) = nodes.get(pref)
                && Self::is_eligible(node, active_of(node), req)
            {
                return Ok(node);
            }
            return Err(no_capacity_err(req));
        }

        let ro_datasets: Vec<&str> = req
            .mounts
            .iter()
            .filter(|m| m.kind == VolumeKind::ObjectStoreRo)
            .map(|m| m.source.trim().trim_matches('/'))
            .filter(|s| !s.is_empty())
            .collect();

        let mut best: Option<(i64, &'a NodeRecord)> = None;
        for node in nodes.values() {
            let active = active_of(node);
            if !Self::is_eligible(node, active, req) {
                continue;
            }
            let score = Self::score_node(node, active, req, &ro_datasets);
            match best {
                None => best = Some((score, node)),
                Some((best_score, best_node)) => {
                    if score > best_score
                        || (score == best_score && node.node_id < best_node.node_id)
                    {
                        best = Some((score, node));
                    }
                }
            }
        }

        best.map(|(_, n)| n).ok_or_else(|| no_capacity_err(req))
    }

    fn is_eligible(node: &NodeRecord, active_sandboxes: usize, req: &PlacementRequest<'_>) -> bool {
        if node.state != NodeState::Ready || !node.capabilities.supports_current_protocol() {
            return false;
        }
        if req.exclude_node == Some(node.node_id.as_str()) {
            return false;
        }
        if active_sandboxes >= node.max_sandboxes {
            return false;
        }
        if req.require_linux_exec && !node.capabilities.linux_namespaces {
            return false;
        }
        if req.require_cgroup_v2
            && !has_required_cgroup_controllers(node, req.required_cgroup_controllers)
        {
            return false;
        }
        labels_match(&node.labels, req.node_selector)
    }

    fn score_node(
        node: &NodeRecord,
        active_sandboxes: usize,
        req: &PlacementRequest<'_>,
        ro_datasets: &[&str],
    ) -> i64 {
        let mut score: i64 = 0;

        // 1) Sandbox local cache / soft locality affinity (+50)
        let has_sbx_cache = node.cached_sandboxes.iter().any(|id| {
            id == req.sandbox_id || req.rsandbox_id == Some(id.as_str())
        }) || req.soft_preferred_node == Some(node.node_id.as_str());
        if has_sbx_cache {
            score += 50;
        }

        // 2) Read-only dataset locality affinity (+25 max)
        if !ro_datasets.is_empty() {
            let hits = ro_datasets
                .iter()
                .filter(|src| node.cached_datasets.iter().any(|d| d == *src))
                .count();
            score += (hits.saturating_mul(25) / ro_datasets.len()) as i64;
        }

        // 3) Least-loaded spread (+30 max)
        let free_slots = node.max_sandboxes.saturating_sub(active_sandboxes);
        score += (free_slots.saturating_mul(30) / node.max_sandboxes.max(1)) as i64;

        // 4) Image already present locally (+15); when expected_image_digest is known, require exact
        //    digest match so stale local image caches do not steal locality from up-to-date nodes.
        let has_matching_image = match req.expected_image_digest {
            Some(exp) => node.image_digests.get(req.image).is_some_and(|d| d == exp),
            None => node.images.iter().any(|img| img == req.image),
        };
        if has_matching_image {
            score += 15;
        }

        // 5) Hard cgroups v2 resource isolation preference (+15 when full required controllers exist)
        if has_required_cgroup_controllers(node, req.required_cgroup_controllers) {
            score += 15;
        }

        score
    }
}

fn has_required_cgroup_controllers(node: &NodeRecord, required: &[&'static str]) -> bool {
    node.capabilities.cgroup_v2
        && required
            .iter()
            .all(|needed| node.capabilities.cgroup_controllers.iter().any(|c| c == needed))
}

fn no_capacity_err(req: &PlacementRequest<'_>) -> OrchError {
    OrchError::no_capacity(format!(
        "no eligible Ready worker node found for sandbox '{}' (image='{}', require_linux_exec={}, require_cgroup_v2={}, required_cgroup_controllers={:?}, preferred={:?})",
        req.sandbox_id,
        req.image,
        req.require_linux_exec,
        req.require_cgroup_v2,
        req.required_cgroup_controllers,
        req.preferred_node
    ))
}

fn labels_match(node_labels: &BTreeMap<String, String>, selector: &BTreeMap<String, String>) -> bool {
    selector
        .iter()
        .all(|(k, v)| node_labels.get(k).map(String::as_str) == Some(v.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeCapabilities;
    use chrono::Utc;

    fn make_node(id: &str, active: usize, max: usize, linux: bool) -> NodeRecord {
        let now = Utc::now();
        NodeRecord {
            image_digests: Default::default(),
            node_id: id.to_string(),
            rpc_url: format!("http://127.0.0.1:9000/{id}"),
            direct_url: None,
            state: NodeState::Ready,
            capabilities: NodeCapabilities {
                worker_protocol: crate::model::WORKER_PROTOCOL,
                os: if linux { "linux" } else { "macos" }.to_string(),
                arch: "aarch64".to_string(),
                linux_namespaces: linux,
                rootless_overlay: linux,
                cgroup_v2: false,
                cgroup_controllers: Vec::new(),
            },
            max_sandboxes: max,
            active_sandboxes: active,
            cache_used_bytes: 0,
            cache_budget_bytes: 1024 * 1024 * 1024,
            labels: BTreeMap::new(),
            images: vec!["default".to_string()],
            cached_sandboxes: Vec::new(),
            cached_datasets: Vec::new(),
            registered_at: now,
            last_heartbeat_at: now,
        }
    }

    #[test]
    fn scheduler_prefers_locality_spread_and_filters_draining() {
        let mut nodes = BTreeMap::new();
        let mut n1 = make_node("worker-a", 5, 10, true);
        n1.cached_sandboxes.push("sbx_1".to_string());
        let n2 = make_node("worker-b", 1, 10, true);
        let mut n3 = make_node("worker-c", 0, 10, true);
        n3.state = NodeState::Draining;
        let n4 = make_node("worker-mac", 0, 10, false);

        nodes.insert(n1.node_id.clone(), n1);
        nodes.insert(n2.node_id.clone(), n2);
        nodes.insert(n3.node_id.clone(), n3);
        nodes.insert(n4.node_id.clone(), n4);

        let empty = BTreeMap::new();
        // Sandbox already cached on worker-a gets +50 locality bonus -> picks worker-a
        let picked = Scheduler::select_node(
            &nodes,
            &PlacementRequest {
                sandbox_id: "orch_1",
                rsandbox_id: Some("sbx_1"),
                image: "default",
                expected_image_digest: None,
                node_selector: &empty,
                mounts: &[],
                require_linux_exec: true,
                require_cgroup_v2: false,
                required_cgroup_controllers: &[],
                preferred_node: None,
                soft_preferred_node: None,
                exclude_node: None,
            },
        )
        .unwrap();
        assert_eq!(picked.node_id, "worker-a");

        // Fresh sandbox prefers least-loaded Ready Linux node -> worker-b (never Draining worker-c or macOS)
        let picked2 = Scheduler::select_node(
            &nodes,
            &PlacementRequest {
                sandbox_id: "orch_2",
                rsandbox_id: None,
                image: "default",
                expected_image_digest: None,
                node_selector: &empty,
                mounts: &[],
                require_linux_exec: true,
                require_cgroup_v2: false,
                required_cgroup_controllers: &[],
                preferred_node: None,
                soft_preferred_node: None,
                exclude_node: None,
            },
        )
        .unwrap();
        assert_eq!(picked2.node_id, "worker-b");
    }

    #[test]
    fn scheduler_filters_and_prefers_cgroup_v2_capabilities() {
        let mut nodes = BTreeMap::new();
        let n_plain = make_node("worker-plain", 0, 10, true);
        let mut n_partial = make_node("worker-partial", 0, 10, true);
        n_partial.capabilities.cgroup_v2 = true;
        n_partial.capabilities.cgroup_controllers = vec!["memory".into(), "pids".into()];
        let mut n_full = make_node("worker-full", 0, 10, true);
        n_full.capabilities.cgroup_v2 = true;
        n_full.capabilities.cgroup_controllers =
            vec!["cpu".into(), "memory".into(), "pids".into()];

        nodes.insert(n_plain.node_id.clone(), n_plain);
        nodes.insert(n_partial.node_id.clone(), n_partial);
        nodes.insert(n_full.node_id.clone(), n_full);

        let empty = BTreeMap::new();

        // 1) Required mode with ["cpu", "memory", "pids"] MUST select ONLY `worker-full`.
        let picked = Scheduler::select_node(
            &nodes,
            &PlacementRequest {
                sandbox_id: "orch_cg1",
                rsandbox_id: None,
                image: "default",
                expected_image_digest: None,
                node_selector: &empty,
                mounts: &[],
                require_linux_exec: true,
                require_cgroup_v2: true,
                required_cgroup_controllers: &["cpu", "memory", "pids"],
                preferred_node: None,
                soft_preferred_node: None,
                exclude_node: None,
            },
        )
        .unwrap();
        assert_eq!(picked.node_id, "worker-full");

        // 2) Required mode pinning `worker-partial` (missing `cpu`) MUST fail with NoCapacity.
        let err = Scheduler::select_node(
            &nodes,
            &PlacementRequest {
                sandbox_id: "orch_cg2",
                rsandbox_id: None,
                image: "default",
                expected_image_digest: None,
                node_selector: &empty,
                mounts: &[],
                require_linux_exec: true,
                require_cgroup_v2: true,
                required_cgroup_controllers: &["cpu", "memory", "pids"],
                preferred_node: Some("worker-partial"),
                soft_preferred_node: None,
                exclude_node: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, crate::error::OrchErrorCode::NoCapacity);

        // 3) Auto mode (`require_cgroup_v2: false`) prefers `worker-full` over equally loaded `worker-plain`.
        let auto_picked = Scheduler::select_node(
            &nodes,
            &PlacementRequest {
                sandbox_id: "orch_cg3",
                rsandbox_id: None,
                image: "default",
                expected_image_digest: None,
                node_selector: &empty,
                mounts: &[],
                require_linux_exec: true,
                require_cgroup_v2: false,
                required_cgroup_controllers: &["cpu", "memory", "pids"],
                preferred_node: None,
                soft_preferred_node: None,
                exclude_node: None,
            },
        )
        .unwrap();
        assert_eq!(auto_picked.node_id, "worker-full");
    }

    #[test]
    fn test_pass7_scheduler_image_digest_locality_and_soft_preferred() {
        let mut nodes = BTreeMap::new();
        let mut n_stale = make_node("worker-a", 1, 10, true);
        n_stale.images = vec!["py-app".to_string()];
        n_stale
            .image_digests
            .insert("py-app".to_string(), "sha256:old-digest".to_string());

        let mut n_fresh = make_node("worker-b", 1, 10, true);
        n_fresh.images = vec!["py-app".to_string()];
        n_fresh
            .image_digests
            .insert("py-app".to_string(), "sha256:new-digest".to_string());

        nodes.insert(n_stale.node_id.clone(), n_stale);
        nodes.insert(n_fresh.node_id.clone(), n_fresh);

        let empty = BTreeMap::new();
        // 1) When `expected_image_digest` is provided, stale local cache on worker-a MUST NOT
        //    win the +15 locality bonus over worker-b carrying the current digest!
        let picked = Scheduler::select_node(
            &nodes,
            &PlacementRequest {
                sandbox_id: "orch_dig",
                rsandbox_id: None,
                image: "py-app",
                expected_image_digest: Some("sha256:new-digest"),
                node_selector: &empty,
                mounts: &[],
                require_linux_exec: true,
                require_cgroup_v2: false,
                required_cgroup_controllers: &[],
                preferred_node: None,
                soft_preferred_node: None,
                exclude_node: None,
            },
        )
        .unwrap();
        assert_eq!(picked.node_id, "worker-b");

        // 2) `soft_preferred_node` prefers an eligible node even without `cached_sandboxes`,
        //    and falls back cleanly to another Ready node if the soft-preferred node is absent/offline!
        let picked_soft = Scheduler::select_node(
            &nodes,
            &PlacementRequest {
                sandbox_id: "orch_soft1",
                rsandbox_id: None,
                image: "py-app",
                expected_image_digest: Some("sha256:new-digest"),
                node_selector: &empty,
                mounts: &[],
                require_linux_exec: true,
                require_cgroup_v2: false,
                required_cgroup_controllers: &[],
                preferred_node: None,
                soft_preferred_node: Some("worker-a"),
                exclude_node: None,
            },
        )
        .unwrap();
        assert_eq!(picked_soft.node_id, "worker-a");

        let picked_fallback = Scheduler::select_node(
            &nodes,
            &PlacementRequest {
                sandbox_id: "orch_soft2",
                rsandbox_id: None,
                image: "py-app",
                expected_image_digest: Some("sha256:new-digest"),
                node_selector: &empty,
                mounts: &[],
                require_linux_exec: true,
                require_cgroup_v2: false,
                required_cgroup_controllers: &[],
                preferred_node: None,
                soft_preferred_node: Some("worker-offline"),
                exclude_node: None,
            },
        )
        .unwrap();
        assert_eq!(picked_fallback.node_id, "worker-b");
    }
}
