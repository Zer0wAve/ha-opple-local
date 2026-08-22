# 欧普/欧享家 Wi-Fi 灯本地控制（HA 自定义组件）

本程序99%是vibe coding产物，可能会有各种奇怪现象，请issue反馈继续优化。

## 为什么需要这个组件

欧普云端款固件（CLASS_SKU `0x29010013`，也实测了 `0x29010001` / `0x29010002`）
保留了本地 UDP 控制协议（端口 55001），但有两个官方 `opple` 集成处理不了的怪癖：

1. **应答序列号固定**：这类固件的应答序列号恒为 `0x6a68`、从不回显请求值，
   官方库（pyoppleio）把每包应答当不匹配丢弃，集成永远初始化失败
   （表现为填了 IP 也加不上灯）。本组件不校验序列号。
2. **首条控制命令后应答加密**：QUERY 应答从明文变成 MAC 异或加密，
   组件会处理（含被动识别：电源字节非 0/1 时自动按加密解析）。

## 安装

### HACS（推荐）

HACS → 自定义仓库 → 添加本仓库地址，类型选 **集成**，
然后在 HACS 里搜索 "Opple Light (Local)" 安装，装完重启 HA。

### 手动

把 `custom_components/opple_local/` 整个目录拷到 HA 配置目录：

```
/config/custom_components/opple_local/
    manifest.json
    __init__.py
    light.py
```

Docker 版即挂载到 `/config` 的那个卷。拷完重启 Home Assistant。

## 配置（configuration.yaml）

```yaml
light:
  - platform: opple_local
    host: 192.168.0.xxx
    name: 书房灯
    color_temp: true
    max_kelvin: 5700
```

| 参数 | 默认 | 说明 |
|---|---|---|
| `host` | 必填 | 灯的 IP（建议先在路由器做 DHCP 静态绑定） |
| `name` | Opple Light | 实体名称 |
| `color_temp` | `false` | 开启色温支持 |
| `max_kelvin` | `6500` | 色温上限；欧普这批灯 App 标称 2700–5700K，可设 `5700` |

## 已验证设备

| 型号/SKU | 固件 | 实测 |
|---|---|---|
| `0x29010013`（Digt_32E3 / Digt_B50D） | 0xB0B → 0xB0F（升级后仍兼容） | ✅ 开关/亮度/色温 |
| `0x29010001`（opple_6664） | 0xB08 | ✅ 开关/亮度/色温 |
| `0x29010002`（Digt_30E4） | 0xB08 | ✅ 开关/亮度/色温 |

色温下发按 pyoppleio 约定发 Kelvin；回读刻度未精确校准，如有偏差欢迎提 issue。

## 注意

- 零依赖，不需要 requirements。
- 请在路由器上给灯做 DHCP 静态绑定，IP 变了集成会失联。
- 协议逆向参考 [jedmeng/python-oppleio](https://github.com/jedmeng/python-oppleio)（MIT/Apache-2.0）。