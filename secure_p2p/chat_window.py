"""Widgets are touched only on the Tk thread. Other threads go through `_call_on_ui`."""

import queue
import threading
import time
import tkinter as tk
from collections import deque
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from secure_p2p.audio import AudioError, VoicePlayer, VoiceRecorder
from secure_p2p.chat_log import YOU, ChatLog
from secure_p2p.cipher import KeyLength
from secure_p2p.discovery import MAX_PORT, parse_port
from secure_p2p.downloads import save_to_downloads
from secure_p2p.message_box import MessageBox, StagedMedia
from secure_p2p.peer import (
    TCP_PORT,
    AttachmentReceived,
    AttachmentSent,
    Closed,
    Connected,
    Peer,
    PeerEvent,
    StatusChanged,
    TextReceived,
    TextSent,
)
from secure_p2p.protocol import CHUNK_SIZE, TEXT_ENCODING, Attachment, FrameTooLargeError, Role
from secure_p2p.theme import ACCENT_BUTTON_STYLE, BUTTON_STYLE, FONT, Theme, px

WINDOW_TITLE = "gparkman"
WINDOW_WIDTH = 800
WINDOW_HEIGHT = 600
MIN_WINDOW_HEIGHT = 300
UI_POLL_MS = 50
# After this long, waiting calls let the window redraw first, so a flood of messages can't freeze it.
UI_CALLS_SECONDS = 0.05
REDRAW_MS = 10
SOUND_BAR_COUNT = 7
SOUND_BAR_MS = 80
EDGE_PADDING = 12
GAP = 7
LABEL_GAP = 5
PASSWORD_MASK = "•"
IP_ENTRY_WIDTH = 14
PORT_ENTRY_WIDTH = 5
PASSWORD_ENTRY_WIDTH = 12
KEY_LENGTHS = (KeyLength.AES_256, KeyLength.AES_128, KeyLength.TRIPLE_DES_56)
FILE_TYPES = [
    ("All Files", "*.*"),
    ("Document Files", "*.txt *.md *.pdf *.docx"),
    ("Audio Files", "*.mp3 *.wav *.aac *.flac"),
    ("Video Files", "*.mp4 *.mov *.avi"),
    ("Image Files", "*.png *.jpg *.jpeg *.gif *.bmp"),
]
SPEAKER_NAMES = {Role.SERVER: "Host", Role.CLIENT: "Client"}


class ChatWindow:
    def __init__(self, root: tk.Tk):
        self._root = root
        self._peer: Peer | None = None
        self._role = Role.SERVER
        self._recorder: VoiceRecorder | None = None
        self._player = VoicePlayer()
        self._ui_calls: queue.SimpleQueue[tuple[Callable, tuple]] = queue.SimpleQueue()
        # Texts and the goodbye leave in order from one thread, because a slow upload can block a send for seconds.
        self._outbox: queue.Queue[tuple[Callable, tuple]] = queue.Queue()

        root.title(WINDOW_TITLE)
        root.geometry(f"{px(WINDOW_WIDTH)}x{px(WINDOW_HEIGHT)}")
        theme = Theme(root)
        # Locked during a chat, because changing them then would do nothing.
        self._connection_controls: list[ttk.Widget] = []
        self._build_controls()
        self._message_box = MessageBox(
            root,
            theme,
            on_send=self._send_message,
            on_attach=self._browse_for_file,
            on_record=self._toggle_recording,
        )
        # Packed first, so a short window shrinks the chat instead of cutting this off.
        self._message_box.frame.pack(side=tk.BOTTOM, fill=tk.X, padx=px(EDGE_PADDING), pady=(px(GAP), px(EDGE_PADDING)))
        self._chat_log = ChatLog(root, theme, on_play=self._play_voice, on_download=self._save_attachment)
        self._chat_log.frame.pack(fill=tk.BOTH, expand=True, padx=px(EDGE_PADDING))
        self._chat_log.add_status("Not connected")
        self._widen_to_fit()
        self._run_ui_calls()
        threading.Thread(target=self._run_outbox, daemon=True).start()

    def _widen_to_fit(self) -> None:
        """The macOS font is wider than the Windows one, so the top row can need more than the usual width."""
        self._root.update_idletasks()
        width = max(px(WINDOW_WIDTH), self._root.winfo_reqwidth())
        self._root.minsize(width, px(MIN_WINDOW_HEIGHT))
        self._root.geometry(f"{width}x{px(WINDOW_HEIGHT)}")

    def _build_controls(self) -> None:
        controls = ttk.Frame(self._root)
        controls.pack(fill=tk.X, padx=px(EDGE_PADDING), pady=(px(EDGE_PADDING), px(GAP)))
        self._key_choice = tk.IntVar(self._root, KeyLength.AES_256.value)
        # The right side is packed first and the password last, so the password also gets the width that's left.
        for key_length in reversed(KEY_LENGTHS):
            choice = ttk.Radiobutton(
                controls, text=str(key_length.value), variable=self._key_choice, value=key_length.value
            )
            choice.pack(side=tk.RIGHT, padx=(px(GAP), 0))
            self._connection_controls.append(choice)
        ttk.Label(controls, text="Key Length:").pack(side=tk.RIGHT, padx=(px(GAP), 0))
        self._disconnect_button = ttk.Button(
            controls, text="Disconnect", command=self._disconnect, style=BUTTON_STYLE, state=tk.DISABLED
        )
        self._disconnect_button.pack(side=tk.RIGHT, padx=(px(GAP), 0))
        for text, role in (("Connect", Role.CLIENT), ("Host", Role.SERVER)):
            button = ttk.Button(
                controls, text=text, command=lambda role=role: self._start_session(role), style=ACCENT_BUTTON_STYLE
            )
            button.pack(side=tk.RIGHT, padx=(px(GAP), 0))
            self._connection_controls.append(button)
        self._server_ip_entry = self._add_entry(controls, "IP:", width=IP_ENTRY_WIDTH)
        self._port_entry = self._add_entry(controls, "Port:", width=PORT_ENTRY_WIDTH)
        self._port_entry.insert(0, str(TCP_PORT))
        self._password_entry = self._add_entry(controls, "Password:", width=PASSWORD_ENTRY_WIDTH, show=PASSWORD_MASK)
        self._password_entry.pack(fill=tk.X, expand=True)

    def _add_entry(self, parent: tk.Misc, label: str, **options) -> ttk.Entry:
        ttk.Label(parent, text=label).pack(side=tk.LEFT, padx=(0, px(LABEL_GAP)))
        entry = ttk.Entry(parent, font=FONT, **options)
        entry.pack(side=tk.LEFT, padx=(0, px(GAP)))
        self._connection_controls.append(entry)
        return entry

    def _set_connected(self, is_connected: bool) -> None:
        self._disconnect_button.config(state=tk.NORMAL if is_connected else tk.DISABLED)
        for control in self._connection_controls:
            control.config(state=tk.DISABLED if is_connected else tk.NORMAL)

    def _call_on_ui(self, function: Callable, *arguments) -> None:
        self._ui_calls.put((function, arguments))

    def _run_ui_calls(self) -> None:
        # Reschedule even if a call raises, so one failure can't stop the window from updating. Tk still reports it.
        deadline = time.monotonic() + UI_CALLS_SECONDS
        try:
            while not self._ui_calls.empty() and time.monotonic() < deadline:
                function, arguments = self._ui_calls.get()
                function(*arguments)
        finally:
            self._root.after(UI_POLL_MS if self._ui_calls.empty() else REDRAW_MS, self._run_ui_calls)

    def _run_outbox(self) -> None:
        while True:
            function, arguments = self._outbox.get()
            function(*arguments)

    def _start_session(self, role: Role) -> None:
        password = self._password_entry.get()
        if not password:
            messagebox.showerror("Missing Password", "Both people type the same password before connecting.")
            return
        port = parse_port(self._port_entry.get().strip())
        if port is None:
            messagebox.showerror("Invalid Port", f"The port is a whole number from 1 to {MAX_PORT}.")
            return
        if self._peer is not None:
            self._peer.close()
        self._role = role
        peer = Peer(
            role,
            KeyLength(self._key_choice.get()),
            password,
            lambda event: self._call_on_ui(self._handle_peer_event, peer, event),
            tcp_port=port,
            server_ip=self._server_ip_entry.get().strip() or None if role is Role.CLIENT else None,
        )
        self._peer = peer
        peer.start()

    def _disconnect(self) -> None:
        if self._peer is not None:
            self._outbox.put((self._peer.close, (True,)))
        self._set_connected(False)
        self._chat_log.add_status("You disconnected.")

    def _handle_peer_event(self, peer: Peer, event: PeerEvent) -> None:
        if peer is not self._peer:
            return  # A session the user already replaced is still winding down.
        their_name = SPEAKER_NAMES[self._role.other]
        match event:
            case StatusChanged(text):
                self._chat_log.add_status(text)
            case Connected(key_length):
                self._key_choice.set(key_length.value)
                self._set_connected(True)
                self._message_box.focus()
            case Closed():
                self._set_connected(False)
            case TextSent(body, ciphertext):
                self._chat_log.add_message(YOU, body, ciphertext)
            case TextReceived(body, ciphertext):
                self._chat_log.add_message(their_name, body, ciphertext)
            case AttachmentSent(attachment, ciphertext):
                self._chat_log.add_attachment(YOU, attachment, ciphertext)
            case AttachmentReceived(attachment, ciphertext):
                self._chat_log.add_attachment(their_name, attachment, ciphertext)

    def _require_connected_peer(self) -> Peer | None:
        if self._peer is None or not self._peer.is_connected:
            messagebox.showerror("Not Connected", "Connect to someone before you send a message.")
            return None
        return self._peer

    def _send_message(self) -> None:
        body, staged = self._message_box.text, self._message_box.staged
        if not body and staged is None:
            return
        peer = self._require_connected_peer()
        if peer is None:
            return
        if staged is None:
            self._outbox.put((self._send_text, (peer, body)))
        elif len(body.encode(TEXT_ENCODING)) > CHUNK_SIZE:
            messagebox.showerror("Message Too Long", f"Text sent with a file can be up to {CHUNK_SIZE} bytes.")
            return
        else:
            self._message_box.stage(None)
            threading.Thread(target=self._send_staged, args=(peer, staged, body), daemon=True).start()
        self._message_box.text = ""

    def _send_text(self, peer: Peer, body: str) -> None:
        try:
            peer.send_text(body)
        except FrameTooLargeError as error:
            self._call_on_ui(self._return_text, body, "Message Too Long", f"Split it into shorter messages: {error}")
        except Exception as error:
            self._call_on_ui(self._return_text, body, "Transmission Error", _explain_send_failure(peer, error))

    def _return_text(self, body: str, title: str, problem: str) -> None:
        """Puts text that wasn't sent back in the box, above anything typed since."""
        self._message_box.text = f"{body}\n{self._message_box.text}".strip()
        messagebox.showerror(title, problem)

    def _browse_for_file(self) -> None:
        chosen = filedialog.askopenfilename(filetypes=FILE_TYPES)
        if chosen:
            self._message_box.stage(Path(chosen))

    def _toggle_recording(self) -> None:
        if self._recorder is None:
            recorder = VoiceRecorder()
            try:
                recorder.start()
            except AudioError as error:
                messagebox.showerror("Audio Error", str(error))
                return
            self._recorder = recorder
            self._show_loudness(deque([0.0] * SOUND_BAR_COUNT, maxlen=SOUND_BAR_COUNT), recorder)
            return
        wav_bytes = self._recorder.stop()
        self._recorder = None
        self._message_box.show_microphone()
        if wav_bytes:
            self._message_box.stage(Attachment.voice(wav_bytes))

    def _show_loudness(self, loudnesses: deque[float], recorder: VoiceRecorder) -> None:
        if recorder is not self._recorder:
            return  # That recording stopped.
        loudnesses.append(recorder.loudness)
        self._message_box.show_sound_bars(loudnesses)
        self._root.after(SOUND_BAR_MS, self._show_loudness, loudnesses, recorder)

    def _send_staged(self, peer: Peer, staged: StagedMedia, caption: str) -> None:
        try:
            attachment = staged if isinstance(staged, Attachment) else Attachment(staged.name, staged.read_bytes())
        except (OSError, MemoryError) as error:
            reason = error.strerror if isinstance(error, OSError) else "it is too large"
            self._call_on_ui(self._return_text, caption, "File Error", f"Could not read {staged.name}: {reason}")
            return
        try:
            peer.send_attachment(replace(attachment, caption=caption))
        except Exception as error:
            # The box is already empty, so without this line a file still waiting its turn would vanish unnoticed.
            quoted_caption = f' with "{caption}"' if caption else ""
            self._call_on_ui(
                self._chat_log.add_status,
                f"Not sent: {attachment.name}{quoted_caption}. {_explain_send_failure(peer, error)}",
            )

    def _save_attachment(self, attachment: Attachment) -> None:
        try:
            path = save_to_downloads(attachment)
        except OSError as error:
            messagebox.showerror("File Error", f"Could not save {attachment.name}: {error.strerror}")
            return
        self._chat_log.add_status(f"Saved {path.name} to {path.parent}")

    def _play_voice(self, attachment: Attachment) -> None:
        try:
            self._player.play(attachment.content)
        except AudioError as error:
            messagebox.showerror("Playback Error", str(error))

    def stop_audio(self) -> None:
        """Called once the window is gone, because audio runs in processes of its own."""
        self._player.stop()
        if self._recorder is not None:
            self._recorder.stop()


def _explain_send_failure(peer: Peer, error: Exception) -> str:
    """Once a chat ends, the socket's own error only says that the socket is gone."""
    return str(error) if peer.is_connected else "The chat ended first."
