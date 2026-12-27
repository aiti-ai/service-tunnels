// Setup-page copy for the built-in phone access provider (English default,
// Simplified Chinese when the process locale asks for it).

export type PhonePageStrings = Record<string, string>;

const EN: PhonePageStrings = {
  "phone.status.starting": "Connecting…",
  "phone.status.offline": "Cannot reach a node. Check this computer's network, or change the nodes below.",
  "phone.status.waiting": "Ready. No phone is connected directly.",
  "phone.status.connected": "Directly connected phones: %@",
  "phone.status.failed": "EasyTier could not start. service-tunnels keeps trying; the log says why.",
  "phone.status.stopped": "Phone access is off, or the service has restarted. Open this page again from the service-tunnels panel.",
  "phone.page.title": "Connect a Phone",
  "phone.page.choose": "Choose one of these ways:",
  "phone.page.app": "Option 1: Pi Web app for Android (recommended)",
  "phone.page.easytier": "Option 2: EasyTier app on Android",
  "phone.page.install": "Install %@ on your Android phone, add a new network and choose Edit as File.",
  "phone.page.appInstall": "Install %@ on your Android phone.",
  "phone.page.scan": "Scan the code with it. It signs in by itself.",
  "phone.page.copy": "Copy Configuration",
  "phone.page.file": "Download Configuration",
  "phone.page.copied": "Copied",
  "phone.page.paste": "Scan the code below with the camera, or choose Copy Configuration and send the text to the phone. Replace everything there with it, save and run.",
  "phone.page.secret": "Keep the code and configuration private.",
  "phone.page.open": "Open %@ in the phone's browser and sign in with your service-tunnels account.",
  "phone.page.iphone": "Option 3: EasyTier app on iPhone (experimental)",
  "phone.page.iphoneInstall": "Install %@ from the App Store. It is a paid app and not sold in mainland China.",
  "phone.page.iphoneImport": "Download the configuration, send the file to the iPhone (for example with AirDrop), and choose Import Config under Management in EasyTier. Or copy it over: create a network there, choose Edit in Text, replace everything and save. Then connect.",
  "phone.page.iphoneVpn": "EasyTier takes the iPhone's VPN slot: another VPN disconnects.",
  "phone.page.network": "Network settings",
  "phone.page.node": "Nodes, separated by commas",
  "phone.page.saveNode": "Change Nodes",
  "phone.page.newKey": "Create a New Key",
  "phone.page.badNode": "Enter addresses such as tcp://example.com:11010.",
  "phone.page.newKeyConfirm": "Create a new key? Every phone loses access until you set it up again.",
  "phone.page.nodeConfirm": "Change the nodes? Every phone loses access until you set it up again.",
  "phone.page.saveFailed": "The change could not be saved. Check the service-tunnels log.",
  "phone.page.noPairing": "A portal user without 2FA is required for one-scan sign-in. Use the EasyTier app and sign in with your service-tunnels account instead.",
  "phone.page.user": "Portal account: %@",
};

const ZH: PhonePageStrings = {
  "phone.status.starting": "正在连接…",
  "phone.status.offline": "连不上节点。请检查这台电脑的网络，或在下方更换节点。",
  "phone.status.waiting": "已就绪，还没有手机直接连上。",
  "phone.status.connected": "已直接连接的手机：%@",
  "phone.status.failed": "EasyTier 无法启动，service-tunnels 会继续重试；原因见日志。",
  "phone.status.stopped": "手机接入已关闭，或服务已重启。请从 service-tunnels 面板重新打开此页面。",
  "phone.page.title": "连接手机",
  "phone.page.choose": "以下方法任选一种：",
  "phone.page.app": "方法一：Pi Web 安卓应用（推荐）",
  "phone.page.easytier": "方法二：安卓手机上的 EasyTier 应用",
  "phone.page.install": "在安卓手机上安装 %@，添加新网络并选择“编辑为文件”。",
  "phone.page.appInstall": "在安卓手机上下载并安装 %@。",
  "phone.page.scan": "用它扫描二维码，会自动登录。",
  "phone.page.copy": "复制配置",
  "phone.page.file": "下载配置",
  "phone.page.copied": "已复制",
  "phone.page.paste": "用相机扫描下方二维码得到文字，或者点“复制配置”并发到手机。把文字粘贴进去替换全部内容，保存并运行。",
  "phone.page.secret": "请妥善保管网络密钥和配置。",
  "phone.page.open": "在手机浏览器中打开 %@，用 service-tunnels 账号登录。",
  "phone.page.iphone": "方法三：iPhone 上的 EasyTier 应用（实验性）",
  "phone.page.iphoneInstall": "在 App Store 安装 %@。它是付费应用，中国大陆区未上架。",
  "phone.page.iphoneImport": "下载配置，把文件传到 iPhone（例如用隔空投送），在 EasyTier 的“管理”中选择“导入配置”。也可以复制配置并发到 iPhone，在“管理”中创建网络，选择“编辑为文本”，替换全部内容并保存。然后连接。",
  "phone.page.iphoneVpn": "EasyTier 会占用 iPhone 的 VPN，连接时其他 VPN 会断开。",
  "phone.page.network": "网络设置",
  "phone.page.node": "节点（多个用逗号隔开）",
  "phone.page.saveNode": "更换节点",
  "phone.page.newKey": "生成新密钥",
  "phone.page.badNode": "请输入类似 tcp://example.com:11010 的地址。",
  "phone.page.newKeyConfirm": "生成新密钥？所有手机都需要重新设置才能连接。",
  "phone.page.nodeConfirm": "更换节点？所有手机都需要重新设置才能连接。",
  "phone.page.saveFailed": "更改未能保存，请检查 service-tunnels 日志。",
  "phone.page.noPairing": "一键登录需要未开启 2FA 的 portal 用户。请使用 EasyTier 应用并通过 service-tunnels 账号登录。",
  "phone.page.user": "Portal 账号：%@",
};

export function detectPhoneLang(env: NodeJS.ProcessEnv = process.env): "en" | "zh" {
  const raw = (env.ST_PHONE_LANG || env.LC_ALL || env.LC_MESSAGES || env.LANG || "").toLowerCase();
  return raw.startsWith("zh") ? "zh" : "en";
}

export function phonePageStrings(lang: "en" | "zh"): PhonePageStrings {
  return lang === "zh" ? ZH : EN;
}
