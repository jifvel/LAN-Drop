![LAN Drop 局域网闪传](docs/cover.svg)

# LAN Drop · 局域网闪传

在 Windows 上拖入文件，把链接发给同一局域网内的同伴。对方用电脑或手机浏览器即可下载，无需安装客户端。

[下载 Windows x64 安装包](https://github.com/jifvel/LAN-Drop/releases/download/v1.2.2/LAN-Drop-1.2.2-x64.msi) · [查看版本说明](https://github.com/jifvel/LAN-Drop/releases/tag/v1.2.2)

## 三步分享

1. 安装后从开始菜单打开 LAN-Drop，创建临时分享栏。
2. 拖入文件并开启分享，将当前栏的链接发给接收方。
3. 保持发送端在线。接收方用浏览器打开链接，下载完成后关闭分享。

## 示例场景 · 工程小组交付

| 分享栏 | 示例文件 | 使用方式 |
| --- | --- | --- |
| 现场核对 | A-01.dwg、节点详图.pdf | 临时开启，核对后停止 |
| 课程协作 | Model.ifc、版本说明.txt | 长期保留，按需更新 |

每栏有独立文件列表、开关和链接。替换或移除文件无需重建整个分享。软件只负责传输，不解析图纸或模型。

## 技术实现

- Tkinter 与 TkDND 处理中文文件名和拖放，浏览器端通过 HTTP 下载。
- 支持 HEAD 和 Range，便于支持断点续传的下载工具按区间读取文件。
- 后台进程维护长期分享。临时分享依赖界面心跳，关闭最后一个分享栏后仍可重新创建。

## 使用边界

仅在可信局域网分享获准分发的文件。普通 HTTP 不加密，公开分享可能被同网设备发现。可按栏设置密码或 HTTPS。自签名证书需要单独验证来源，无法确认时请停止连接。卸载前请先关闭所有分享并退出后台程序。卸载保留用户配置和原始文件。

## 从源码运行

Windows x64，已使用 Python 3.15 测试。建议在独立虚拟环境执行。

~~~powershell
python -m pip install -r requirements.txt
python lan_drop.py
~~~

完整测试会启动临时服务和窗口，请在隔离环境运行。

~~~powershell
python -m unittest discover -s tests -v
~~~

## 制作安装包

安装 WiX Toolset 3.14.1，指定包含 candle.exe 和 light.exe 的目录。

~~~powershell
python -m pip install pyinstaller==6.22.3
.\installer\Build.ps1 -WixBin 'C:\Tools\WiX'
~~~

生成的 EXE 和 MSI 位于 dist 目录。安装包未签名。项目代码采用 [MIT 许可](LICENSE)，第三方组件保留各自许可。
