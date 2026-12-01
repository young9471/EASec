import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "EASec",
  productName: "EASec 具身智能安全评估平台",
  tagline: "Embodied AI Security Assessment Platform",
  username: "EASec",
  upstream: "Based on ARTEX-IOT (AGPL-3.0)",
  version: packageJson.version,
  copyright: `© ${currentYear}, EASec.`,
  // 站点 logo：换图后把 V 值加一，浏览器就不会继续用旧缓存。
  // logo 是完整标识（含 EASec 字标，用于登录/初始化页）；
  // logoMark 只有图形部分（侧边栏 40px 处用，字标在那种尺寸下不可读）。
  logo: "/easec-logo.svg?v=1",
  logoMark: "/easec-mark.svg?v=1",
  meta: {
    title: "EASec — 具身智能安全评估平台",
    description: "面向机器人、机器狗与无人车的 APP 逆向、实机协议检测、PoC 验证与报告平台",
  },
};