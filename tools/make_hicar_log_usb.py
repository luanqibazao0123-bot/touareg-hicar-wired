#!/usr/bin/env python3
"""一键把普通 U 盘做成 HiCar 日志导出盘。

用法:
    python3 tools/make_hicar_log_usb.py <U盘路径>

在 U 盘根目录创建空文件夹 hicar_logs（触发导出的标记）。
若盘里有 Data/ 或 Meta/（刷机盘），会拒绝执行并提示先改名，
避免插车时误触发刷机。
"""
import os
import sys


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    usb = sys.argv[1]
    if not os.path.isdir(usb):
        print(f"错误: {usb} 不是一个存在的目录（请传 U 盘挂载路径）")
        return 1
    for name in ("Data", "Meta"):
        if os.path.isdir(os.path.join(usb, name)):
            print(f"错误: U 盘根目录有 {name}/ 文件夹，这是刷机盘，插车会触发刷机。")
            print("请先把 Data 改名为 _Data、Meta 改名为 _Meta，再重新运行。")
            return 1
    target = os.path.join(usb, "hicar_logs")
    os.makedirs(target, exist_ok=True)
    print(f"完成: {target} 已创建（空文件夹即可，里面不用放文件）。")
    print("下一步: 先在车上复现问题，不要熄火/重启车机，")
    print("把 U 盘插到前排数据 USB 口，等 15 秒拔下，日志就在 hicar_logs 文件夹里。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
