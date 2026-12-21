import tkinter as tk

from secure_p2p.chat_window import ChatWindow


def main() -> None:
    root = tk.Tk()
    ChatWindow(root)
    root.mainloop()


if __name__ == "__main__":
    main()
