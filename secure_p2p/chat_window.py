"""Widgets are touched only on the Tk thread. Other threads go through `_call_on_ui`."""

import queue
import threading
import tkinter as tk
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from tkinter import filedialog, messagebox

from secure_p2p.audio import AudioError, VoiceRecorder, play_wav
from secure_p2p.chat_log import CiphertextLog, PlaintextLog
from secure_p2p.cipher import KeyLength
from secure_p2p.discovery import MAX_PORT, parse_port
from secure_p2p.peer import (
    TCP_PORT,
    AttachmentReceived,
    CiphertextShown,
    Closed,
    Connected,
    NotConnectedError,
    Peer,
    PeerEvent,
    StatusChanged,
    TextReceived,
)
from secure_p2p.protocol import CHUNK_SIZE, TEXT_ENCODING, Attachment, FrameTooLargeError, Role
from secure_p2p.theme import (
    ACCENT_BLUE,
    ACCENT_RED,
    BOLD_FONT,
    BOX_BACKGROUND,
    BUTTON_BACKGROUND,
    ENTRY_FONT,
    FONT,
    MUTED_TEXT_COLOR,
    RECORDING_BUTTON_BACKGROUND,
    TEXT_COLOR,
    WINDOW_BACKGROUND,
    make_button,
)

WINDOW_TITLE = "Secure-P2P"
WINDOW_SIZE = "1100x700"
UI_POLL_MS = 50
SHIFT_KEY_MASK = 0x0001
EDGE_PADDING = 10
GAP = 5
WIDE_GAP = 15
MESSAGE_BOX_HEIGHT_LINES = 4
BUTTON_GAP = 2
BOX_BOTTOM_GAP = 8
BUTTON_WIDTH = 8
WIDE_BUTTON_WIDTH = 10
PASSWORD_ENTRY_WIDTH = 16
PASSWORD_MASK = "•"
IP_ENTRY_WIDTH = 16
PORT_ENTRY_WIDTH = 6
DISCOVERY_HINT = "(leave blank to find the server on your network)"
NO_MEDIA_STAGED = "No file or voice clip selected."
FILE_TYPES = [
    ("All Files", "*.*"),
    ("Document Files", "*.txt *.md *.pdf *.docx"),
    ("Audio Files", "*.mp3 *.wav *.aac *.flac"),
    ("Video Files", "*.mp4 *.mov *.avi"),
    ("Image Files", "*.png *.jpg *.jpeg *.gif *.bmp"),
]
SPEAKER_LABELS = {Role.SERVER: "Server: ", Role.CLIENT: "Client: "}

# A file is read only when it's sent. A voice clip is already in memory.
StagedMedia = Path | Attachment


class ChatWindow:
    def __init__(self, root: tk.Tk):
        self._root = root
        self._peer: Peer | None = None
        self._role = Role.SERVER
        self._staged: StagedMedia | None = None
        self._recorder: VoiceRecorder | None = None
        self._ui_calls: queue.SimpleQueue[tuple[Callable, tuple]] = queue.SimpleQueue()

        root.title(WINDOW_TITLE)
        root.geometry(WINDOW_SIZE)
        root.config(bg=WINDOW_BACKGROUND)
        root.option_add("*Font", FONT)
        self._build_controls()
        columns = tk.Frame(root, bg=WINDOW_BACKGROUND)
        columns.pack(fill=tk.BOTH, expand=True, padx=EDGE_PADDING, pady=GAP)
        self._build_left_column(columns)
        self._build_right_column(columns)
        self._run_ui_calls()

    def _build_controls(self) -> None:
        controls = tk.Frame(self._root, pady=EDGE_PADDING, bg=WINDOW_BACKGROUND)
        controls.pack(fill=tk.X, padx=EDGE_PADDING)
        self._role_choice = tk.StringVar(value=Role.SERVER.value)
        self._key_choice = tk.IntVar(value=KeyLength.AES_256.value)
        self._add_label(controls, "Mode:")
        self._add_radio(controls, "Server User", self._role_choice, Role.SERVER.value, self._on_role_change)
        self._add_radio(controls, "Client User", self._role_choice, Role.CLIENT.value, self._on_role_change)
        self._add_label(controls, "    Key Length:")
        self._key_radios = [
            self._add_radio(controls, "56-bit", self._key_choice, KeyLength.TRIPLE_DES_56.value),
            self._add_radio(controls, "128-bit", self._key_choice, KeyLength.AES_128.value),
            self._add_radio(controls, "256-bit", self._key_choice, KeyLength.AES_256.value),
        ]
        self._add_label(controls, "    Password:")
        self._password_entry = self._add_entry(controls, PASSWORD_ENTRY_WIDTH, show=PASSWORD_MASK)
        make_button(
            controls, "Start Server / Connect", self._start_session, color=ACCENT_BLUE, font=BOLD_FONT, height=1
        ).pack(side=tk.LEFT, padx=WIDE_GAP)
        self._disconnect_button = make_button(controls, "Disconnect", self._disconnect, state=tk.DISABLED)
        self._disconnect_button.pack(side=tk.LEFT, padx=GAP)

        address_row = tk.Frame(self._root, bg=WINDOW_BACKGROUND)
        address_row.pack(fill=tk.X, padx=EDGE_PADDING)
        self._add_label(address_row, "Server IP:")
        self._server_ip_entry = self._add_entry(address_row, IP_ENTRY_WIDTH)
        self._add_label(address_row, DISCOVERY_HINT, MUTED_TEXT_COLOR)
        self._add_label(address_row, "    Port:")
        self._port_entry = self._add_entry(address_row, PORT_ENTRY_WIDTH)
        self._port_entry.insert(0, str(TCP_PORT))
        self._on_role_change()

    def _add_label(self, parent: tk.Misc, text: str, color: str = TEXT_COLOR) -> None:
        tk.Label(parent, text=text, bg=WINDOW_BACKGROUND, fg=color, font=FONT).pack(side=tk.LEFT, padx=GAP)

    def _add_entry(self, parent: tk.Misc, width: int, **options) -> tk.Entry:
        entry = tk.Entry(
            parent,
            width=width,
            font=ENTRY_FONT,
            bg=BOX_BACKGROUND,
            fg=TEXT_COLOR,
            disabledbackground=WINDOW_BACKGROUND,
            **options,
        )
        entry.pack(side=tk.LEFT, padx=GAP)
        return entry

    def _add_panel(self, parent: tk.Misc, title: str) -> tk.LabelFrame:
        panel = tk.LabelFrame(
            parent,
            text=title,
            font=BOLD_FONT,
            padx=EDGE_PADDING,
            pady=EDGE_PADDING,
            bg=WINDOW_BACKGROUND,
            fg=TEXT_COLOR,
        )
        panel.pack(fill=tk.X)
        return panel

    def _add_radio(
        self, parent: tk.Misc, text: str, variable: tk.Variable, value, command: Callable[[], None] | None = None
    ) -> tk.Radiobutton:
        radio = tk.Radiobutton(
            parent,
            text=text,
            variable=variable,
            value=value,
            command=command,
            bg=WINDOW_BACKGROUND,
            fg=TEXT_COLOR,
            disabledforeground=MUTED_TEXT_COLOR,
            selectcolor=BOX_BACKGROUND,
            font=FONT,
        )
        radio.pack(side=tk.LEFT)
        return radio

    def _on_role_change(self) -> None:
        # The client follows whatever key length the server picks, and only the client needs the server's IP.
        is_server = self._role_choice.get() == Role.SERVER.value
        for radio in self._key_radios:
            radio.config(state=tk.NORMAL if is_server else tk.DISABLED)
        self._server_ip_entry.config(state=tk.DISABLED if is_server else tk.NORMAL)

    def _build_left_column(self, parent: tk.Misc) -> None:
        column = tk.Frame(parent, bg=WINDOW_BACKGROUND)
        column.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, GAP))
        self._plaintext_log = PlaintextLog(column, on_play=self._play_voice, on_download=self._save_attachment)
        self._plaintext_log.frame.pack(fill=tk.BOTH, expand=True, pady=(0, GAP))

        message_box = self._add_panel(column, "Send Message:")
        self._message_entry = tk.Text(
            message_box,
            font=ENTRY_FONT,
            wrap=tk.WORD,
            height=MESSAGE_BOX_HEIGHT_LINES,
            bg=BOX_BACKGROUND,
            fg=TEXT_COLOR,
            insertbackground=TEXT_COLOR,
            highlightbackground=WINDOW_BACKGROUND,
        )
        self._message_entry.pack(fill=tk.X, expand=True, pady=(0, BOX_BOTTOM_GAP))
        self._message_entry.bind("<Return>", self._on_return_key)
        buttons = tk.Frame(message_box, bg=WINDOW_BACKGROUND)
        buttons.pack(fill=tk.X)
        self._record_button = make_button(
            buttons, "Record Voice", self._toggle_recording, color=ACCENT_RED, font=BOLD_FONT, width=WIDE_BUTTON_WIDTH
        )
        self._record_button.pack(side=tk.LEFT, padx=BUTTON_GAP)
        make_button(buttons, "Browse...", self._browse_for_file, width=BUTTON_WIDTH).pack(side=tk.LEFT, padx=BUTTON_GAP)
        make_button(buttons, "Send", self._send_message, color=ACCENT_BLUE, font=BOLD_FONT, width=BUTTON_WIDTH).pack(
            side=tk.RIGHT, padx=BUTTON_GAP
        )
        self._clear_button = make_button(buttons, "Clear", self._clear_staged, state=tk.DISABLED, width=BUTTON_WIDTH)
        self._clear_button.pack(side=tk.RIGHT, padx=BUTTON_GAP)
        # Packed last, so a long file name is cut off instead of pushing the buttons out.
        self._media_status = tk.Label(
            buttons, text=NO_MEDIA_STAGED, fg=MUTED_TEXT_COLOR, anchor="w", font=FONT, bg=WINDOW_BACKGROUND
        )
        self._media_status.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=GAP)

    def _build_right_column(self, parent: tk.Misc) -> None:
        column = tk.Frame(parent, bg=WINDOW_BACKGROUND)
        column.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(GAP, 0))
        self._ciphertext_log = CiphertextLog(column)
        self._ciphertext_log.frame.pack(fill=tk.BOTH, expand=True, pady=(0, GAP))

    def _call_on_ui(self, function: Callable, *arguments) -> None:
        self._ui_calls.put((function, arguments))

    def _run_ui_calls(self) -> None:
        # Reschedule even if a call raises, so one failure can't stop the window from updating. Tk still reports it.
        try:
            while not self._ui_calls.empty():
                function, arguments = self._ui_calls.get()
                function(*arguments)
        finally:
            self._root.after(UI_POLL_MS, self._run_ui_calls)

    def _start_session(self) -> None:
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
        self._role = Role(self._role_choice.get())
        peer = Peer(
            self._role,
            KeyLength(self._key_choice.get()),
            password,
            lambda event: self._call_on_ui(self._handle_peer_event, peer, event),
            tcp_port=port,
            server_ip=self._server_ip_entry.get().strip() or None if self._role is Role.CLIENT else None,
        )
        self._peer = peer
        self._disconnect_button.config(state=tk.DISABLED)
        peer.start()

    def _disconnect(self) -> None:
        if self._peer is not None:
            self._peer.close(should_notify_peer=True)
        self._disconnect_button.config(state=tk.DISABLED)
        self._plaintext_log.add_status("[*] You have been disconnected.")

    def _handle_peer_event(self, peer: Peer, event: PeerEvent) -> None:
        if peer is not self._peer:
            return  # A session the user already replaced is still winding down.
        other_role = self._role.other
        match event:
            case StatusChanged(text):
                self._plaintext_log.add_status(text)
            case Connected():
                self._disconnect_button.config(state=tk.NORMAL)
            case Closed():
                self._disconnect_button.config(state=tk.DISABLED)
            case CiphertextShown(payload):
                self._ciphertext_log.add_payload(payload)
            case TextReceived(body):
                self._plaintext_log.add_message(SPEAKER_LABELS[other_role], body, other_role)
            case AttachmentReceived(attachment):
                self._plaintext_log.add_attachment(SPEAKER_LABELS[other_role], attachment, other_role)

    def _require_connected_peer(self) -> Peer | None:
        if self._peer is None or not self._peer.is_connected:
            messagebox.showerror("Error", "No active connection!")
            return None
        return self._peer

    def _on_return_key(self, event: tk.Event) -> str | None:
        if event.state & SHIFT_KEY_MASK:
            return None  # Shift+Return adds a new line.
        self._send_message()
        return "break"

    def _send_message(self) -> None:
        body = self._message_entry.get("1.0", tk.END).strip()
        if not body and self._staged is None:
            return
        peer = self._require_connected_peer()
        if peer is None:
            return
        is_sent = self._send_text(peer, body) if self._staged is None else self._send_staged(peer, self._staged, body)
        if is_sent:
            self._message_entry.delete("1.0", tk.END)

    def _send_text(self, peer: Peer, body: str) -> bool:
        try:
            peer.send_text(body)
        except FrameTooLargeError as error:
            messagebox.showerror("Message Too Long", f"Split it into shorter messages: {error}")
            return False
        except (OSError, NotConnectedError) as error:
            messagebox.showerror("Transmission Error", str(error))
            return False
        self._plaintext_log.add_message("You: ", body, self._role)
        return True

    def _send_staged(self, peer: Peer, staged: StagedMedia, caption: str) -> bool:
        if len(caption.encode(TEXT_ENCODING)) > CHUNK_SIZE:
            messagebox.showerror("Message Too Long", f"Text sent with a file can be up to {CHUNK_SIZE} bytes.")
            return False
        self._clear_staged()
        threading.Thread(target=self._send_in_background, args=(peer, staged, caption, self._role), daemon=True).start()
        return True

    def _browse_for_file(self) -> None:
        chosen = filedialog.askopenfilename(filetypes=FILE_TYPES)
        if chosen:
            self._stage(Path(chosen))

    def _toggle_recording(self) -> None:
        if self._recorder is None:
            recorder = VoiceRecorder()
            try:
                recorder.start()
            except AudioError as error:
                messagebox.showerror("Audio Error", str(error))
                return
            self._recorder = recorder
            self._record_button.config(text="Stop Recording", bg=RECORDING_BUTTON_BACKGROUND)
            self._media_status.config(text="Recording voice...", fg=ACCENT_RED)
            return
        wav_bytes = self._recorder.stop()
        self._recorder = None
        self._record_button.config(text="Record Voice", bg=BUTTON_BACKGROUND)
        self._stage(Attachment.voice(wav_bytes) if wav_bytes else self._staged)

    def _clear_staged(self) -> None:
        self._stage(None)

    def _stage(self, staged: StagedMedia | None) -> None:
        self._staged = staged
        match staged:
            case None:
                self._media_status.config(text=NO_MEDIA_STAGED, fg=MUTED_TEXT_COLOR)
            case Path():
                self._media_status.config(
                    text=f"Attached: {staged.name} ({staged.stat().st_size} bytes)", fg=TEXT_COLOR
                )
            case Attachment():
                self._media_status.config(
                    text=f"Attached: voice recording ({len(staged.content)} bytes)", fg=TEXT_COLOR
                )
        self._clear_button.config(state=tk.DISABLED if staged is None else tk.NORMAL)
        self._message_entry.focus_set()  # So Return sends it.

    def _send_in_background(self, peer: Peer, staged: StagedMedia, caption: str, role: Role) -> None:
        try:
            attachment = staged if isinstance(staged, Attachment) else Attachment(staged.name, staged.read_bytes())
        except OSError as error:
            self._call_on_ui(self._report_unreadable_file, error, caption)
            return
        attachment = replace(attachment, caption=caption)
        self._call_on_ui(self._plaintext_log.add_attachment, "You: ", attachment, role)
        try:
            peer.send_attachment(attachment)
        except (OSError, NotConnectedError) as error:
            self._call_on_ui(self._report_send_failure, peer, error)

    def _report_unreadable_file(self, error: OSError, caption: str) -> None:
        self._message_entry.insert("1.0", caption)  # It wasn't sent, so it goes back in the box.
        messagebox.showerror("File Error", str(error))

    def _report_send_failure(self, peer: Peer, error: Exception) -> None:
        if peer is self._peer and peer.is_connected:
            messagebox.showerror("Transmission Error", str(error))
        # Otherwise the session already ended, and the log says why, so a popup would only repeat it.

    def _save_attachment(self, attachment: Attachment) -> None:
        chosen = filedialog.asksaveasfilename(
            defaultextension=".wav" if attachment.is_voice else "", initialfile=attachment.name
        )
        if not chosen:
            return
        try:
            Path(chosen).write_bytes(attachment.content)
        except OSError as error:
            messagebox.showerror("Error", f"Could not save file: {error}")
            return
        messagebox.showinfo("Success", f"File successfully saved to {chosen}")

    def _play_voice(self, attachment: Attachment) -> None:
        threading.Thread(target=self._play_in_background, args=(attachment.content,), daemon=True).start()

    def _play_in_background(self, wav_bytes: bytes) -> None:
        try:
            play_wav(wav_bytes)
        except AudioError as error:
            self._call_on_ui(messagebox.showerror, "Playback Error", str(error))
