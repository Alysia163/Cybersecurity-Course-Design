"""独立防御入口。Kali 负责 MAC 准入和扩展防御。"""

from defense import Mode, main


if __name__ == "__main__":
    # 选择独立模式，逐帧判定由 defense.py 执行。
    raise SystemExit(main(Mode.STANDALONE))
