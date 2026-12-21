# Secure-P2P

Secure-P2P is a two-person chat app for a local network, written in Python with Tkinter. It sends text, files, images and voice clips, encrypted with 128-bit AES or 56-bit TripleDES. The window shows each message as plaintext on the left and as the hex ciphertext that crossed the network on the right, labeled with its sender, sequence number, key generation and IV.

**Status:** Every feature below works. The tests cover the cipher, the wire protocol, WAV encoding and a real server and client on one machine. There is no CI yet.

## What it does

- One person starts as the **Server User**. It listens on TCP port 5000, or the port typed in **Port**, and broadcasts its address and port on UDP port 5001 every second.
- The other starts as the **Client User**. With **Server IP** left blank, it waits for that broadcast, then connects, so nobody on the same local network types an address. To reach a server on another network, type its IP and port instead. The server's router must forward that port.
- Both sides type the same password before they connect. The server picks the key length, and the client follows it. If the passwords differ, both sides say so and nothing is sent. 128-bit uses AES. 56-bit uses two-key TripleDES.
- Text messages send with Return. Shift+Return adds a new line. A text over about 128 KiB is refused, so split it or send it as a file.
- **Browse...** stages any file. **Record Voice** records from the microphone until you press it again. **Send Staged** encrypts and sends either one.
- Received images show a thumbnail. Voice clips get a **Play** button. Every file gets a **Download** button.
- **Disconnect** tells the other side, and both logs say so.

## Security

This app demonstrates the ciphers. It doesn't protect real secrets. Both sides turn the shared password into a master key with PBKDF2-SHA256, 600,000 rounds, and a random salt the server sends when the client connects. HKDF-SHA256 then derives the session key from the master key, a random session ID and the key length, so each session gets a new key. Every frame carries an HMAC-SHA256 tag over its IV, its ciphertext, who sent it and its place in the stream, so a changed, replayed or reflected frame closes the connection. Before any chat, each side sends an encrypted hello that the other must open, which proves both typed the same password. Each direction moves to a new key every 24 frames, which keeps TripleDES far below the roughly 32 GB it can safely encrypt under one key.

## Requirements

- Python 3.10 or later, with Tkinter. The python.org installers include Tkinter. Homebrew's Python needs `brew install python-tk`. On Debian or Ubuntu, install `python3-tk`.
- PortAudio, which the app needs to start because it loads the audio module at launch. The `sounddevice` wheels bundle it on macOS and Windows. On Linux, install `libportaudio2`.
- Two computers on the same local network, or two windows on one computer.

## Install

```
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On Windows, activate the environment with `.venv\Scripts\activate` instead.

## Build

There is no build step. Python runs the source directly.

## Run

```
python -m secure_p2p
```

1. In the first window, choose **Server User** and a key length, type a password, then press **Start Server / Connect**.
2. In the second window, choose **Client User**, type the same password, then press **Start Server / Connect**. The client uses whatever key length the server chose. The client finds the server within a second or two.
3. Type a message, or stage a file or voice clip and press **Send Staged**.

The server uses TCP port 5000 unless you type another, and discovery uses UDP port 5001. If a firewall asks, allow Python to accept incoming connections. The first recording asks for microphone permission.

## Test

```
pip install -r requirements-dev.txt
python -m unittest
ruff format --check .
ruff check .
```

The unit tests cover the cipher, tampered, replayed and reflected frames, rekeying while both sides send at once, a wrong password, an oversized frame, the wire format, file chunking, WAV encoding, image previews of corrupt files, restarting a session on the same ports, and a real server and client that find each other over UDP on this machine. The tests don't open the window or touch the microphone or speakers. No CI runs on pull requests yet.

## Documentation

- [Architecture](docs/architecture/README.md)
- [Coding standards](docs/standards/README.md)
