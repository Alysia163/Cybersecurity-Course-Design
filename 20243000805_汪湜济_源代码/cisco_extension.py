"""思科扩展入口。交换机负责基础准入，Kali 负责扩展防御。"""

from defense import Mode, main


if __name__ == "__main__":
    # 使用 Cisco restrict 模式下的共享防御逻辑。
    raise SystemExit(main(Mode.CISCO_EXTENSION))
