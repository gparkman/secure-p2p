# Architecture

Secure-P2P is a Tkinter app that lets two people on one local network chat and swap files and voice clips over an encrypted TCP connection. The window shows each message's ciphertext next to its plaintext.

## Where the code lives

```
secure_p2p/   # cipher, wire protocol, networking, audio and the window
tests/        # one test file per tested module
docs/         # architecture and coding standards
```

- `cipher.py`, `protocol.py` and `peer.py` never import Tkinter, so tests run them without a window.
- `protocol.py` is pure. It turns messages into bytes and back.
- Only `chat_window.py`, `chat_log.py` and `theme.py` touch widgets, and only from the Tk thread.

## Where to make common changes

| Change | Files |
| --- | --- |
| Add a message type | `protocol.py`, then `Peer._receive_until_closed`, then `tests/test_protocol.py` |
| Add a peer event the window shows | `peer.py`, then `ChatWindow._handle_peer_event` |
| Change a cipher or the key derivation | `cipher.py`, then `tests/test_cipher.py` |
| Change a port or discovery timing | constants at the top of `peer.py` |
| Add a control | `chat_window.py` |
| Change how a log row looks | `chat_log.py` |
| Change a colour or font | `theme.py` |

## The main parts

1. `main()` in `__main__.py` creates the Tk root and a `ChatWindow`.
2. `ChatWindow` builds the window. **Start Server / Connect** makes a `Peer` with the chosen role and a `SessionCipher` for the chosen key length.
3. `Peer` finds the other side, holds the TCP connection, encrypts and decrypts frames, and reports `PeerEvent` values.
4. `SessionCipher` derives one key per session and encrypts each message with a fresh IV.
5. `protocol.py` encodes each `Message`, splits an `Attachment` into a header and 64 KiB chunks, and `AttachmentAssembler` rebuilds it.
6. `PlaintextLog` and `CiphertextLog` in `chat_log.py` show the conversation. `VoiceRecorder` and `play_wav` in `audio.py` record and play voice clips.

## How it runs

- **Tk thread.** Runs every widget update. `ChatWindow._run_ui_calls` drains a queue every 50 ms. Other threads reach the window only through `ChatWindow._call_on_ui`.
- **Peer thread.** One per session. It connects, then reads frames until the connection ends.
- **Broadcast thread.** The server sends its address over UDP once a second until a client connects.
- **Send threads.** **Send Staged** sends on a short-lived thread so a large file doesn't freeze the window. One lock keeps frames from interleaving, and another lets only one attachment send at a time.
- **Audio.** `sounddevice` calls `VoiceRecorder` from its own thread. Playback runs on a short-lived thread.

## How data moves through it

```mermaid
flowchart LR
    A[ChatWindow] -->|Text or Attachment| B[Peer._send]
    B -->|encode_message| C[SessionCipher.encrypt]
    C -->|frame_payload| D[(TCP)]
    D -->|_read_frame| E[SessionCipher.decrypt]
    E -->|decode_message| F[Peer._receive_until_closed]
    F -->|PeerEvent via queue| G[ChatWindow._handle_peer_event]
```

A frame is a 4-byte length followed by the IV and ciphertext. Before encryption, every message is one type byte followed by its body:

| Type | Body |
| --- | --- |
| 0, text | UTF-8 text |
| 1, file header | 2-byte name length, the UTF-8 name, 8-byte size |
| 2, chunk | Up to 64 KiB of the file or clip |
| 3, disconnect | Nothing |
| 4, voice header | 8-byte size |

All integers are big-endian. `tests/test_protocol.py` pins the layout. Text and transfer headers show their hex payload in the ciphertext log. Chunks don't.

## What it stores

Nothing. Messages and received files live in memory until the window closes. **Download** writes a file only where the user picks.

## What it depends on

- `cryptography` gives PBKDF2, AES, TripleDES and PKCS7. Only `cipher.py` imports it. TripleDES needs version 43 or later.
- `sounddevice` and `numpy` record and play audio. Only `audio.py` imports them.
- `Pillow` makes image thumbnails. Only `chat_log.py` imports it.

## How the tests are organized

The tests use `unittest`, one file per module. `tests/test_peer.py` starts a real server and client on spare ports, so it covers discovery and TCP too. The window, microphone and speakers have no automated tests. Commands are in [Test](../../README.md#test).

## Words this project uses

- attachment: a file or voice clip with its name and bytes.
- discovery: the server's UDP broadcast of its address.
- frame: a 4-byte length followed by one encrypted message.
- key length: 56 for TripleDES or 128 for AES. Both sides must pick the same one.
- staged media: the file or voice clip waiting for **Send Staged**.
