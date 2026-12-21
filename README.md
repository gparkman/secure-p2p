# Secure-P2P

Secure-P2P is a two-person chat app for a local network, written in Python with Tkinter. It sends text, files, images and voice clips, encrypted with 128-bit AES or 56-bit TripleDES. The window shows each message as plaintext on the left and as the hex ciphertext that crossed the network on the right.

**Status:** Every feature below works. The tests cover the cipher, the wire protocol, WAV encoding and a real server and client on one machine. There is no CI yet.

## What it does

- One person starts as the **Server User**. It listens on TCP port 5000 and broadcasts its address on UDP port 5001 every second.
- The other starts as the **Client User**. It waits for that broadcast, then connects. Both people stay on the same local network, and nobody types an IP address.
- Both sides pick the same key length before they connect. 128-bit uses AES. 56-bit uses two-key TripleDES.
- Text messages send with Return. Shift+Return adds a new line.
- **Browse...** stages any file. **Record Voice** records from the microphone until you press it again. **Send Staged** encrypts and sends either one.
- Received images show a thumbnail. Voice clips get a **Play** button. Every file gets a **Download** button.
- **Disconnect** tells the other side, and both logs say so.

## Security

This app demonstrates the ciphers. It doesn't protect real secrets. Both sides derive the key from a password and salt that are fixed in `secure_p2p/cipher.py`, so anyone with this code can decrypt the traffic. CBC mode has no message authentication, so a tampered frame isn't detected. A real messenger would agree on a key per session and use an authenticated mode such as AES-GCM.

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

1. In the first window, choose **Server User** and a key length, then press **Start Server / Connect**.
2. In the second window, choose **Client User** and the same key length, then press **Start Server / Connect**. The client finds the server within a second or two.
3. Type a message, or stage a file or voice clip and press **Send Staged**.

The server uses TCP port 5000, and discovery uses UDP port 5001. If a firewall asks, allow Python to accept incoming connections. The first recording asks for microphone permission.

## Test

```
pip install -r requirements-dev.txt
python -m unittest
ruff format --check .
ruff check .
```

The unit tests cover the cipher, including payloads encrypted by an earlier version, so a change that breaks compatibility with them fails. They also cover the wire format, file chunking, WAV encoding, image previews of corrupt files, restarting a session on the same ports, and a real server and client that find each other over UDP on this machine. The tests don't open the window or touch the microphone or speakers. No CI runs on pull requests yet.

## Documentation

- [Architecture](docs/architecture/README.md)
- [Coding standards](docs/standards/README.md)
