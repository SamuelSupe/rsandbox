import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';

export type Locale = 'en' | 'zh';

const STORAGE_KEY = 'rsandbox_ui_lang';

const MESSAGES: Record<Locale, Record<string, string>> = {
  en: {
    'nav.overview': 'Overview',
    'nav.sandboxes': 'Sandboxes',
    'nav.nodes': 'Nodes',
    'nav.images': 'Images',
    'nav.profiles': 'Profiles',
    'nav.types': 'Types & MCP',
    'nav.audit': 'Audit & Metrics',
    'section.overview': 'Cluster Overview',
    'section.workbench': 'Sandbox Workbench',
    'section.controlPlane': 'Control Plane',
    'topbar.search': 'Search…',
    'topbar.refresh': 'Refresh now',
    'topbar.obsSettings': 'Observability Links',
    'topbar.signOut': 'Sign out',
    'topbar.offline': 'Offline',
    'topbar.degraded': 'Degraded',
    'topbar.localSingleNode': 'Local Single-Node',
    'topbar.local': 'Local',
    'topbar.noToken': 'Local Dev (No Token)',
    'topbar.objectStore': 'Object Store',
    'topbar.mcpHttp': 'MCP HTTP',
    'topbar.enabled': 'Enabled',
    'topbar.localOnly': 'Local Only',
    'topbar.exposed': 'Exposed',
    'topbar.disabled': 'Disabled',
    'obs.title': 'Observability Deep Links',
    'obs.subtitle': 'Configure external Grafana dashboards and distributed trace viewer templates.',
    'obs.grafanaLabel': 'Grafana Dashboard URL',
    'obs.grafanaHint': 'Optional link shown on Overview and Audit & Metrics pages (http/https only).',
    'obs.traceLabel': 'Trace Viewer URL Template',
    'obs.traceHint': 'Use {request_id} placeholder, e.g. https://jaeger.internal/search?tags=request_id%3D{request_id}',
    'obs.openGrafana': 'Open Grafana',
    'obs.openTrace': 'Trace',
    'obs.save': 'Save Links',
    'obs.clear': 'Reset',
    'obs.saved': 'Observability links updated',
    'common.cancel': 'Cancel',
    'common.save': 'Save',
    'common.delete': 'Delete',
    'common.refresh': 'Refresh',
    'common.close': 'Close',
    'common.loading': 'Loading…',
    'common.create': 'Create',
    'common.edit': 'Edit',
    'common.copy': 'Copy',
    'common.download': 'Download',
    'common.upload': 'Upload',
    'common.all': 'All',
    'common.none': 'None',
    'mounts.title': 'Volume Mounts',
    'mounts.add': 'Add Mount',
    'mounts.empty': 'No volume mounts configured. Add Object Storage (RO/RW) or Host Path mounts.',
    'mounts.name': 'Name',
    'mounts.kind': 'Kind',
    'mounts.source': 'Source',
    'mounts.target': 'Target (optional)',
    'mounts.mode': 'Mode',
    'mounts.exec': 'Allow Exec',
    'mounts.plaintext': 'Plaintext',
    'sandbox.tab.overview': 'Overview & Execs',
    'sandbox.tab.console': 'Exec Console',
    'sandbox.tab.sessions': 'Sessions & Services',
    'sandbox.tab.files': 'Workspace Files',
    'sandbox.tab.sqlite': 'SQLite DB',
    'sandbox.tab.keychain': 'Keychain',
    'sandbox.tab.snapshots': 'Snapshots',
    'sandbox.tab.network': 'Network',
    'sandbox.tab.access': 'Access & MCP',
    'sessions.title': 'Persistent Execution Sessions',
    'sessions.subtitle': 'Stateful shell, Python, and Node REPLs inside the full Linux isolation stack (auto-flushed on encrypted sandboxes).',
    'sessions.new': 'New Session',
    'sessions.starting': 'Starting…',
    'sessions.empty': 'No active persistent sessions. Start a shell, Python, or Node session above.',
    'sessions.runSnippet': 'Run Snippet',
    'sessions.running': 'Running…',
    'sessions.interrupt': 'Interrupt',
    'services.title': 'Managed Background Services',
    'services.subtitle': 'Long-running daemons with bounded 512 KiB ring-buffer logs, readiness regex probing, and automatic cleanup on hibernate/stop.',
    'services.start': 'Start Service',
    'services.empty': 'No background services running in this sandbox.',
    'services.logs': 'Logs',
    'services.stop': 'Stop',
    'sandboxes.selected': '{count} selected',
    'sandboxes.bulkHibernate': 'Hibernate',
    'sandboxes.bulkStop': 'Stop',
    'sandboxes.bulkDestroy': 'Destroy',
    'sandboxes.cleanDead': 'Clean Terminated / Failed',
    'sandboxes.pageSize': 'Per page',
    'sandboxes.prev': 'Prev',
    'sandboxes.next': 'Next',
    'images.pullStream': 'Pull OCI Image',
    'images.deleteImage': 'Delete Image',
    'mcp.playground': 'MCP Tool Playground',
    'mcp.callTool': 'Execute Tool',
    'mcp.listTools': 'Live tools/list',
    'mcp.formMode': 'Schema Form',
    'mcp.jsonMode': 'Raw JSON',
    'mcp.toolsTab': 'Tools',
    'mcp.resourcesTab': 'Resources',
    'mcp.cancelCall': 'Cancel',
    'sandbox.fork': 'Fork',
    'sandbox.forkTitle': 'Fork / Clone Sandbox',
    'sandbox.forkDesc': 'Create an independent child sandbox (CoW reflink for plaintext, fresh DEK stream re-encryption for encrypted sandboxes).',
    'files.grep': 'Grep',
    'files.patch': 'Patch',
  },
  zh: {
    'nav.overview': '集群概览',
    'nav.sandboxes': '沙箱管理',
    'nav.nodes': '工作节点',
    'nav.images': '镜像仓库',
    'nav.profiles': '配置模板',
    'nav.types': '类型与 MCP',
    'nav.audit': '审计与指标',
    'section.overview': '集群概览',
    'section.workbench': '沙箱工作台',
    'section.controlPlane': '管理控制面',
    'topbar.search': '全局搜索…',
    'topbar.refresh': '立即刷新',
    'topbar.obsSettings': '可观测性外链',
    'topbar.signOut': '退出登录',
    'topbar.offline': '已离线',
    'topbar.degraded': '降级运行',
    'topbar.localSingleNode': '本地单节点',
    'topbar.local': '单节点',
    'topbar.noToken': '本地开发模式（无 Token）',
    'topbar.objectStore': '对象存储',
    'topbar.mcpHttp': 'MCP 接口',
    'topbar.enabled': '已启用',
    'topbar.localOnly': '仅本地',
    'topbar.exposed': '已开放',
    'topbar.disabled': '已关闭',
    'obs.title': '可观测性跳转链接配置',
    'obs.subtitle': '配置外部 Grafana 监控面板和分布式链路追踪（Jaeger / Tempo）URL 模板。',
    'obs.grafanaLabel': 'Grafana 仪表盘链接',
    'obs.grafanaHint': '选填，将显示在概览页与审计指标页（仅允许 http/https）。',
    'obs.traceLabel': 'Trace 追踪链接模板',
    'obs.traceHint': '使用 {request_id} 占位符，例如 https://jaeger.internal/search?tags=request_id%3D{request_id}',
    'obs.openGrafana': '打开 Grafana',
    'obs.openTrace': '查看链路',
    'obs.save': '保存链接',
    'obs.clear': '重置',
    'obs.saved': '可观测性外链已保存',
    'common.cancel': '取消',
    'common.save': '保存',
    'common.delete': '删除',
    'common.refresh': '刷新',
    'common.close': '关闭',
    'common.loading': '加载中…',
    'common.create': '创建',
    'common.edit': '编辑',
    'common.copy': '复制',
    'common.download': '下载',
    'common.upload': '上传',
    'common.all': '全部',
    'common.none': '无',
    'mounts.title': '数据卷挂载',
    'mounts.add': '添加挂载卷',
    'mounts.empty': '未配置数据卷挂载，可添加对象存储（只读/读写）或宿主机目录挂载。',
    'mounts.name': '名称',
    'mounts.kind': '类型',
    'mounts.source': '源路径 / 前缀',
    'mounts.target': '容器路径（可选）',
    'mounts.mode': '读写模式',
    'mounts.exec': '允许执行',
    'mounts.plaintext': '明文挂载',
    'sandbox.tab.overview': '概览与执行',
    'sandbox.tab.console': '命令与终端',
    'sandbox.tab.sessions': '会话与服务',
    'sandbox.tab.files': '工作区文件',
    'sandbox.tab.sqlite': 'SQLite 数据库',
    'sandbox.tab.keychain': '密钥保险箱',
    'sandbox.tab.snapshots': '快照管理',
    'sandbox.tab.network': '网络与日志',
    'sandbox.tab.access': '访问与 MCP',
    'sessions.title': '持久化执行会话',
    'sessions.subtitle': '在完整 Linux 隔离栈内运行有状态 shell / Python / Node REPL（加密沙箱自动刷新持久化）。',
    'sessions.new': '新建会话',
    'sessions.starting': '启动中…',
    'sessions.empty': '暂无活跃持久化会话，可在上方启动 shell / Python / Node 会话。',
    'sessions.runSnippet': '运行代码片段',
    'sessions.running': '执行中…',
    'sessions.interrupt': '中断 (SIGINT)',
    'services.title': '托管后台服务',
    'services.subtitle': '长驻后台进程，内置 512 KiB 环形日志缓冲、就绪正则探测及休眠/停止自动清理。',
    'services.start': '启动服务',
    'services.empty': '当前沙箱暂无运行中的托管后台服务。',
    'services.logs': '查看日志',
    'services.stop': '停止',
    'sandboxes.selected': '已选 {count} 项',
    'sandboxes.bulkHibernate': '批量休眠',
    'sandboxes.bulkStop': '批量停止',
    'sandboxes.bulkDestroy': '批量销毁',
    'sandboxes.cleanDead': '清理已终止 / 失败沙箱',
    'sandboxes.pageSize': '每页条数',
    'sandboxes.prev': '上一页',
    'sandboxes.next': '下一页',
    'images.pullStream': '拉取 OCI 镜像',
    'images.deleteImage': '删除镜像',
    'mcp.playground': 'MCP 工具调试台',
    'mcp.callTool': '调用工具',
    'mcp.listTools': '拉取 tools/list',
    'mcp.formMode': '表单模式',
    'mcp.jsonMode': '原始 JSON',
    'mcp.toolsTab': '工具调用',
    'mcp.resourcesTab': '资源浏览',
    'mcp.cancelCall': '取消执行',
    'sandbox.fork': '分叉克隆',
    'sandbox.forkTitle': '分叉克隆沙箱 (Fork)',
    'sandbox.forkDesc': '基于当前状态或历史快照创建独立子沙箱（明文 CoW 写时复制，加密沙箱自动生成独立 DEK 并流式重加密）。',
    'files.grep': '全文搜索',
    'files.patch': '补丁编辑',
  },
};

interface I18nContextValue {
  lang: Locale;
  setLang: (lang: Locale) => void;
  toggleLang: () => void;
  t: (key: string, vars?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

function detectInitialLang(): Locale {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === 'en' || saved === 'zh') return saved;
  } catch {
    // ignore storage errors
  }
  return 'en';
}

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [lang, setLangState] = useState<Locale>(detectInitialLang);

  const setLang = useCallback((next: Locale) => {
    setLangState(next);
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // ignore
    }
  }, []);

  const toggleLang = useCallback(() => {
    setLang(lang === 'en' ? 'zh' : 'en');
  }, [lang, setLang]);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const t = useCallback(
    (key: string, vars?: Record<string, string | number>): string => {
      const table = MESSAGES[lang] ?? MESSAGES.en;
      let text = table[key] ?? MESSAGES.en[key] ?? key;
      if (vars) {
        for (const [k, v] of Object.entries(vars)) {
          text = text.replaceAll(`{${k}}`, () => String(v));
        }
      }
      return text;
    },
    [lang],
  );

  const ctxValue = useMemo(
    () => ({ lang, setLang, toggleLang, t }),
    [lang, setLang, toggleLang, t],
  );

  return <I18nContext.Provider value={ctxValue}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error('useI18n must be used inside I18nProvider');
  return ctx;
}
