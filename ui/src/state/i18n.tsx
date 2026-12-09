import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';

export type Locale = 'en' | 'zh';
const STORAGE_KEY = 'rsandbox_ui_lang';

const DICT: Record<string, [string, string]> = {
  'nav.overview': ['Overview', '集群概览'],
  'nav.sandboxes': ['Sandboxes', '沙箱管理'],
  'nav.nodes': ['Nodes', '工作节点'],
  'nav.images': ['Images', '镜像仓库'],
  'nav.profiles': ['Profiles', '配置模板'],
  'nav.types': ['Types & MCP', '类型与 MCP'],
  'nav.audit': ['Audit & Metrics', '审计与指标'],
  'section.overview': ['Cluster Overview', '集群概览'],
  'section.workbench': ['Sandbox Workbench', '沙箱工作台'],
  'section.controlPlane': ['Control Plane', '管理控制面'],
  'topbar.search': ['Search…', '全局搜索…'],
  'topbar.refresh': ['Refresh now', '立即刷新'],
  'topbar.obsSettings': ['Observability Links', '可观测性外链'],
  'topbar.signOut': ['Sign out', '退出登录'],
  'topbar.offline': ['Offline', '已离线'],
  'topbar.degraded': ['Degraded', '降级运行'],
  'topbar.localSingleNode': ['Local Single-Node', '本地单节点'],
  'topbar.local': ['Local', '单节点'],
  'topbar.noToken': ['Local Dev (No Token)', '本地开发模式（无 Token）'],
  'topbar.objectStore': ['Object Store', '对象存储'],
  'topbar.mcpHttp': ['MCP HTTP', 'MCP 接口'],
  'topbar.enabled': ['Enabled', '已启用'],
  'topbar.localOnly': ['Local Only', '仅本地'],
  'topbar.exposed': ['Exposed', '已开放'],
  'topbar.disabled': ['Disabled', '已关闭'],
  'obs.title': ['Observability Deep Links', '可观测性跳转链接配置'],
  'obs.subtitle': ['Configure external Grafana dashboards and distributed trace viewer templates.', '配置外部 Grafana 监控面板和分布式链路追踪（Jaeger / Tempo）URL 模板。'],
  'obs.grafanaLabel': ['Grafana Dashboard URL', 'Grafana 仪表盘链接'],
  'obs.grafanaHint': ['Optional link shown on Overview and Audit & Metrics pages (http/https only).', '选填，将显示在概览页与审计指标页（仅允许 http/https）。'],
  'obs.traceLabel': ['Trace Viewer URL Template', 'Trace 追踪链接模板'],
  'obs.traceHint': ['Use {request_id} placeholder, e.g. https://jaeger.internal/search?tags=request_id%3D{request_id}', '使用 {request_id} 占位符，例如 https://jaeger.internal/search?tags=request_id%3D{request_id}'],
  'obs.openGrafana': ['Open Grafana', '打开 Grafana'],
  'obs.openTrace': ['Trace', '查看链路'],
  'obs.save': ['Save Links', '保存链接'],
  'obs.clear': ['Reset', '重置'],
  'obs.saved': ['Observability links updated', '可观测性外链已保存'],
  'common.cancel': ['Cancel', '取消'],
  'common.save': ['Save', '保存'],
  'common.delete': ['Delete', '删除'],
  'common.refresh': ['Refresh', '刷新'],
  'common.close': ['Close', '关闭'],
  'common.loading': ['Loading…', '加载中…'],
  'common.create': ['Create', '创建'],
  'common.edit': ['Edit', '编辑'],
  'common.copy': ['Copy', '复制'],
  'common.download': ['Download', '下载'],
  'common.upload': ['Upload', '上传'],
  'common.all': ['All', '全部'],
  'common.none': ['None', '无'],
  'mounts.title': ['Volume Mounts', '数据卷挂载'],
  'mounts.add': ['Add Mount', '添加挂载卷'],
  'mounts.empty': ['No volume mounts configured. Add Object Storage (RO/RW) or Host Path mounts.', '未配置数据卷挂载，可添加对象存储（只读/读写）或宿主机目录挂载。'],
  'mounts.name': ['Name', '名称'],
  'mounts.kind': ['Kind', '类型'],
  'mounts.source': ['Source', '源路径 / 前缀'],
  'mounts.target': ['Target (optional)', '容器路径（可选）'],
  'mounts.mode': ['Mode', '读写模式'],
  'mounts.exec': ['Allow Exec', '允许执行'],
  'mounts.plaintext': ['Plaintext', '明文挂载'],
  'sandbox.tab.overview': ['Overview & Execs', '概览与执行'],
  'sandbox.tab.console': ['Exec Console', '命令与终端'],
  'sandbox.tab.sessions': ['Sessions & Services', '会话与服务'],
  'sandbox.tab.files': ['Workspace Files', '工作区文件'],
  'sandbox.tab.sqlite': ['SQLite DB', 'SQLite 数据库'],
  'sandbox.tab.keychain': ['Keychain', '密钥保险箱'],
  'sandbox.tab.snapshots': ['Snapshots', '快照管理'],
  'sandbox.tab.network': ['Network', '网络与日志'],
  'sandbox.tab.access': ['Access & MCP', '访问与 MCP'],
  'sessions.title': ['Persistent Execution Sessions', '持久化执行会话'],
  'sessions.subtitle': ['Stateful shell, Python, and Node REPLs inside the full Linux isolation stack (auto-flushed on encrypted sandboxes).', '在完整 Linux 隔离栈内运行有状态 shell / Python / Node REPL（加密沙箱自动刷新持久化）。'],
  'sessions.new': ['New Session', '新建会话'],
  'sessions.starting': ['Starting…', '启动中…'],
  'sessions.empty': ['No active persistent sessions. Start a shell, Python, or Node session above.', '暂无活跃持久化会话，可在上方启动 shell / Python / Node 会话。'],
  'sessions.runSnippet': ['Run Snippet', '运行代码片段'],
  'sessions.running': ['Running…', '执行中…'],
  'sessions.interrupt': ['Interrupt', '中断 (SIGINT)'],
  'services.title': ['Managed Background Services', '托管后台服务'],
  'services.subtitle': ['Long-running daemons with bounded 512 KiB ring-buffer logs, readiness regex probing, and automatic cleanup on hibernate/stop.', '长驻后台进程，内置 512 KiB 环形日志缓冲、就绪正则探测及休眠/停止自动清理。'],
  'services.start': ['Start Service', '启动服务'],
  'services.empty': ['No background services running in this sandbox.', '当前沙箱暂无运行中的托管后台服务。'],
  'services.logs': ['Logs', '查看日志'],
  'services.stop': ['Stop', '停止'],
  'sandboxes.selected': ['{count} selected', '已选 {count} 项'],
  'sandboxes.bulkHibernate': ['Hibernate', '批量休眠'],
  'sandboxes.bulkStop': ['Stop', '批量停止'],
  'sandboxes.bulkDestroy': ['Destroy', '批量销毁'],
  'sandboxes.cleanDead': ['Clean Terminated / Failed', '清理已终止 / 失败沙箱'],
  'sandboxes.pageSize': ['Per page', '每页条数'],
  'sandboxes.prev': ['Prev', '上一页'],
  'sandboxes.next': ['Next', '下一页'],
  'images.pullStream': ['Pull OCI Image', '拉取 OCI 镜像'],
  'images.deleteImage': ['Delete Image', '删除镜像'],
  'mcp.playground': ['MCP Tool Playground', 'MCP 工具调试台'],
  'mcp.callTool': ['Execute Tool', '调用工具'],
  'mcp.listTools': ['Live tools/list', '拉取 tools/list'],
  'mcp.formMode': ['Schema Form', '表单模式'],
  'mcp.jsonMode': ['Raw JSON', '原始 JSON'],
  'mcp.toolsTab': ['Tools', '工具调用'],
  'mcp.resourcesTab': ['Resources', '资源浏览'],
  'mcp.cancelCall': ['Cancel', '取消执行'],
  'sandbox.fork': ['Fork', '分叉克隆'],
  'sandbox.forkTitle': ['Fork / Clone Sandbox', '分叉克隆沙箱 (Fork)'],
  'sandbox.forkDesc': ['Create an independent child sandbox (CoW reflink for plaintext, fresh DEK stream re-encryption for encrypted sandboxes).', '基于当前状态或历史快照创建独立子沙箱（明文 CoW 写时复制，加密沙箱自动生成独立 DEK 并流式重加密）。'],
  'files.grep': ['Grep', '全文搜索'],
  'files.patch': ['Patch', '补丁编辑'],
  'role.admin': ['Admin', '管理员'],
  'role.viewer': ['Viewer', '只读'],
  'role.readOnlyNotice': ['Read-only viewer role: write, execution, and secret operations require Admin privileges.', '当前为只读（Viewer）角色：写入、执行与密钥管理操作需要管理员（Admin）权限。'],
  'role.keychainAdminOnly': ['Keychain secrets are restricted to Admin role.', '密钥保险箱仅对管理员（Admin）角色开放。'],
  'role.execAdminOnly': ['Command execution and interactive PTY require Admin role.', '命令执行与交互式终端需要管理员（Admin）权限。'],
  'role.mcpViewerNotice': ['Read-only viewer role cannot invoke MCP tools via OIDC session. Provide an explicit MCP Bearer token above or sign in as Admin.', '只读（Viewer）角色无法通过 OIDC 会话调用 MCP 工具。请在上方填入专用 MCP Bearer Token，或使用管理员账号登录。'],
  'login.signInWithOidc': ['Sign in with {provider}', '使用 {provider} 登录'],
  'login.redirectingOidc': ['Redirecting to {provider}…', '正在跳转至 {provider}…'],
  'login.tokenFallbackToggle': ['Or sign in with Admin API Token', '或使用管理员 API Token 登录'],
  'login.tokenLabel': ['Admin API Bearer Token', '管理员 API Bearer Token'],
  'login.tokenPlaceholder': ['Enter RSANDBOXD_API_TOKEN', '输入 RSANDBOXD_API_TOKEN'],
  'login.verifyEnter': ['Verify & Enter Console', '验证并进入控制台'],
  'login.verifying': ['Verifying token…', '正在验证令牌…'],
  'login.oidcHint': ['OIDC Authorization Code + PKCE with stateless encrypted HttpOnly session cookie — compatible with Active-Active PG HA replicas without sticky sessions.', '基于 OIDC 授权码 + PKCE 与无状态加密 HttpOnly Cookie — 原生兼容 Active-Active PG HA 多副本，无需粘性会话。'],
  'login.tokenHint': ['Stateless Bearer auth — compatible with Active-Active PG HA replicas without sticky sessions and immune to cross-site CSRF.', '无状态 Bearer 认证 — 兼容 Active-Active PG HA 多副本且免疫跨站 CSRF。'],
  'login.err.oidcDisabled': ['OIDC authentication is not enabled on this controller.', '当前控制面未启用 OIDC 登录。'],
  'login.err.providerError': ['The identity provider cancelled or failed authentication. Please try again.', '身份提供商取消或拒绝了登录请求，请重试。'],
  'login.err.stateInvalid': ['Login session expired or state verification failed. Please sign in again.', '登录会话已过期或状态校验失败，请重新发起登录。'],
  'login.err.tokenExchangeFailed': ['Failed to complete OIDC token exchange with the identity provider.', '向身份提供商换取 OIDC 令牌失败，请稍后重试。'],
  'login.err.idTokenInvalid': ['Identity token signature or claim verification failed.', 'OIDC ID Token 签名或声明校验失败。'],
  'login.err.roleDenied': ['Access denied: your account is not assigned an Admin or Viewer role for this console.', '无权访问：当前账号未匹配任何管理员或只读角色规则。'],
  'login.err.unknown': ['OIDC authentication failed. Please try again.', 'OIDC 登录失败，请重试。'],
  'audit.actor': ['Actor', '操作者'],
  'audit.filterActor': ['Filter actor…', '按操作者筛选…'],
};

interface I18nContextValue {
  lang: Locale;
  setLang: (lang: Locale) => void;
  toggleLang: () => void;
  t: (key: string, vars?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [lang, setLangState] = useState<Locale>(() => {
    try { const s = localStorage.getItem(STORAGE_KEY); return s === 'zh' ? 'zh' : 'en'; } catch { return 'en'; }
  });
  const setLang = useCallback((next: Locale) => {
    setLangState(next);
    try { localStorage.setItem(STORAGE_KEY, next); } catch { /* ignore */ }
  }, []);
  const toggleLang = useCallback(() => setLang(lang === 'en' ? 'zh' : 'en'), [lang, setLang]);
  useEffect(() => { document.documentElement.lang = lang; }, [lang]);

  const t = useCallback((key: string, vars?: Record<string, string | number>): string => {
    const pair = DICT[key];
    let text = pair ? pair[lang === 'zh' ? 1 : 0] : key;
    if (vars) for (const [k, v] of Object.entries(vars)) text = text.replaceAll(`{${k}}`, () => String(v));
    return text;
  }, [lang]);

  const value = useMemo(() => ({ lang, setLang, toggleLang, t }), [lang, setLang, toggleLang, t]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error('useI18n must be used inside I18nProvider');
  return ctx;
}
