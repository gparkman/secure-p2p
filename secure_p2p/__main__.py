import tkinter as tk

from secure_p2p.chat_window import ChatWindow


def main() -> None:
    root = tk.Tk()
    window = ChatWindow(root)
    root.mainloop()
    window.stop_audio()


if __name__ == "__main__":
    main()
