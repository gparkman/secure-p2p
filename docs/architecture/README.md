# architecture

Secure-P2P is a Tkinter app that lets two people chat and swap files and voice clips over an encrypted, authenticated TCP connection. the window shows each message's ciphertext next to its plaintext.

## where the code lives

```
secure_p2p/   # cipher, wire protocol, channel, discovery, session, audio and the window
tests/        # unit tests and real sessions on one machine
docs/         # architecture and coding standards
```

- each layer imports only the ones before it: `protocol.py`, `cipher.py`, `channel.py`, `peer.py`, then the window. `discovery.py` stands alone, and `peer.py` and the window use it.
- none of those but the window import Tkinter, so tests run them without one.
- `protocol.py` is pure. it turns messages into bytes and back.
- only `chat_window.py`, `chat_log.py` and `theme.py` touch widgets, and only from the Tk thread.

## where to make common changes

| change | files |
| --- | --- |
| add a message type | `protocol.py`, then `Peer._receive_until_closed`, then `tests/test_protocol.py` |
| add a peer event the window shows | `peer.py`, then `ChatWindow._handle_peer_event` |
| change a cipher or the key derivation | `cipher.py`, then `tests/test_cipher.py` |
| change the handshake or the rekey interval | `channel.py`, then `tests/test_peer.py` |
| change a time limit | constants at the top of `peer.py` |
| change a port | `TCP_PORT` in `peer.py`, `DISCOVERY_PORT` in `discovery.py` |
| add a control | `chat_window.py` |
| change how a log row looks | `chat_log.py` |
| change a colour or font | `theme.py` |

## the main parts

1. `main()` in `__main__.py` creates the Tk root and a `ChatWindow`.
2. `ChatWindow` builds the window. **Start Server / Connect** makes a `Peer` with the chosen role, key length, password, port and, for a client, an optional server IP.
3. `Peer` runs the session. it accepts or makes the TCP connection, opens a `SecureChannel` on it, and reports `PeerEvent` values. `discovery.py` finds the server when no IP was typed.
4. `SecureChannel` owns everything that must agree about one connection: the socket, the cipher and the frame count in each direction. it sends or reads the setup frame and runs the hello exchange. the counts give each frame its sequence number and key generation.
5. `SessionCipher` turns the password and salt into a master key with PBKDF2, derives each generation's encryption and MAC keys with HKDF, encrypts with CBC and a fresh IV, and tags with HMAC-SHA256.
6. `protocol.py` encodes each `Message` and the `SessionSetup`, splits an `Attachment` into a header and 64 KiB chunks, and `AttachmentAssembler` rebuilds it.
7. `PlaintextLog` and `CiphertextLog` in `chat_log.py` show the conversation. `VoiceRecorder` and `play_wav` in `audio.py` record and play voice clips.

## how it runs

- **Tk thread.** runs every widget update. `ChatWindow._run_ui_calls` drains a queue every 50 ms. other threads reach the window only through `ChatWindow._call_on_ui`.
- **peer thread.** one per session. it connects, runs the handshake, then reads frames until the connection ends. a server gives each client 5 seconds to finish the handshake, turns away one that fails, pauses a second and waits for the next. a waiting server also sends `ip:port` over UDP once a second here. the client ignores any datagram that isn't a valid IP address and port, because any machine on the network can send to the discovery port. a client given a server IP skips discovery.
- **heartbeat thread.** one per connected session. it sends a heartbeat every 5 seconds, so 15 seconds of silence means the connection is lost.
- **send threads.** an attachment is sent on a short-lived thread, so a large file doesn't freeze the window. a lock in the channel keeps frames from interleaving and guards the sent-frame count, and one in the peer lets only one attachment send at a time.
- **audio.** `sounddevice` calls `VoiceRecorder` from its own thread. playback runs on a short-lived thread.

## how data moves through it

```mermaid
flowchart LR
    A[ChatWindow] -->|Text or Attachment| B[Peer._send]
    B -->|encode_message| C[SecureChannel.send]
    C -->|encrypt, frame_payload| D[(TCP)]
    D -->|decrypt| E[SecureChannel.receive]
    E -->|decode_message| F[Peer._receive_until_closed]
    F -->|PeerEvent via queue| G[ChatWindow._handle_peer_event]
```

## wire format

a frame is a 4-byte length followed by its payload. a length over 128 KiB closes the connection, and a send that would exceed it raises `FrameTooLargeError` without sending.

1. **setup.** the server's first frame is a `SessionSetup`, unencrypted: a 16-byte salt, a 16-byte session id and a 2-byte key length.
2. **hello.** the client and then the server each send an encrypted `secure-p2p hello`. a side that can't open the other's hello closes the connection, so a wrong password fails before any chat. the server then waits for another client.
3. **messages.** every later payload is the IV, the CBC ciphertext and a 32-byte HMAC-SHA256 tag.

the tag also covers the sender's role and the frame's sequence number in its direction. neither is sent, because each side counts frames itself, so a replayed or reflected frame fails its tag. the hello is frame 0 in each direction. the key generation is the sequence number divided by 24, and HKDF mixes it, the session id and the key length into both keys, so each direction rekeys every 24 frames without any message to agree on it.

before encryption, every message is one type byte followed by its body:

| type | body |
| --- | --- |
| 0, text | UTF-8 text |
| 1, file header | 1 byte that is 1 for a voice clip, a 2-byte name length, the UTF-8 name, an 8-byte size, then the UTF-8 text sent with it, if any |
| 2, chunk | up to 64 KiB of the file or clip |
| 3, disconnect | nothing |
| 4, heartbeat | nothing |

all integers are big-endian, and `tests/test_protocol.py` pins the layouts. text and file headers show their hex payload in the ciphertext log. chunks don't.

## what it stores

nothing. messages and received files live in memory until the window closes. **Download** writes a file only where the user picks.

## what it depends on

- `cryptography` gives PBKDF2, HKDF, HMAC, AES, TripleDES and PKCS7. only `cipher.py` imports it. TripleDES needs version 43 or later.
- `sounddevice` and `numpy` record and play audio. only `audio.py` imports them.
- `Pillow` makes image thumbnails. only `chat_log.py` imports it.

## how the tests are organized

the tests use `unittest`, in files named after the module they test. `tests/test_peer.py` starts real servers and clients on spare ports, so it covers the channel, discovery, typed addresses and TCP too. a hand-made client there sends oversized, replayed and reflected frames, stalls the handshake and goes silent. the window, microphone and speakers have no automated tests. commands are in [test](../../README.md#test).

## words this project uses

- attachment: a file or voice clip with its name, its bytes and the caption sent with it.
- caption: the text typed in the same message as an attachment. it can be empty.
- channel: one TCP connection with its cipher and frame counts, open once both sides prove the password.
- discovery: the server's UDP broadcast of its address and port.
- frame: a 4-byte length followed by its payload.
- heartbeat: an empty message that shows the sender is still there.
- key generation: a frame's sequence number divided by 24. each generation has its own keys.
- key length: 256 or 128 for AES, or 56 for TripleDES. the server picks it, and the client follows.
- salt: 16 random bytes the server sends first, so the same password gives a new master key each session.
- sequence number: a frame's position in its direction, counted from 0 by both sides and never sent.
- session id: 16 random bytes the server sends with the salt. HKDF mixes it into every key.
- staged media: the file or voice clip in the message box, waiting to be sent.
