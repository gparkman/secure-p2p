# Secure-P2P

a two-person encrypted chat app written in Python with Tkinter. it sends text, files, images and voice clips over one TCP connection, encrypted with 256-bit AES by default and authenticated with HMAC-SHA256. the window shows each message as plaintext on the left and as the ciphertext that crossed the network on the right.

## features

- a shared password turns into a fresh key every session (PBKDF2-SHA256, then HKDF-SHA256)
- every frame is encrypted and tagged, so a changed, replayed or reflected frame closes the connection
- an encrypted hello on connect, so a wrong password fails before any chat
- a new key every 24 frames in each direction
- a connection that goes silent for 15 seconds is reported and closed
- the server announces itself on the local network, or the client types an IP and port
- a message can carry text, a file or voice clip, or both together
- 256-bit AES, with 128-bit AES and 56-bit TripleDES as options
- text, any file, image thumbnails and recorded voice clips with play and download buttons
- a ciphertext log that shows the hex of each text message and file header

## security notes

- this is a learning project. it is not hardened for real secrets.
- both people share the password out of band, such as in person.
- anyone who records a session can try to guess the password offline. a long password makes that slow, and 600,000 PBKDF2 rounds slow each guess.
- TripleDES is weaker than AES. keep 256-bit unless you want to compare them.
- the server keeps waiting after a wrong password, so someone on the network can keep guessing, about once a second. use a long password.
- the server's first frame (salt, session id, key length) is sent in the clear. changing it only makes the hello fail.

## requirements

- Python 3.10 or later, with Tkinter. the python.org installers include Tkinter. Homebrew's Python needs `brew install python-tk`. on Debian or Ubuntu, install `python3-tk`.
- PortAudio, which the app loads at launch. the `sounddevice` wheels bundle it on macOS and Windows. on Linux, install `libportaudio2`.
- two computers, or two windows on one computer.

## setup

```
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

on Windows, activate the environment with `.venv\Scripts\activate` instead. there is no build step.

## run

```
python -m secure_p2p
```

## usage

1. in the first window, choose **Server User** and a key length, type a password, then press **Start Server / Connect**.
2. in the second window, choose **Client User** and type the same password. leave **Server IP** blank to find the server on the local network, or type the server's IP and port. then press **Start Server / Connect**.
3. type a message and press Return or **Send**. Shift+Return adds a new line.
4. press **Browse...** to attach a file, or **Record Voice** to record until you press it again. Return sends the attachment with whatever you typed, and **Clear** takes it off.
5. press **Disconnect** to end the chat. the other side's log says so.

## protocol overview

1. the client connects over TCP. every frame is a 4-byte length and then its payload. a frame over 128 KiB closes the connection.
2. the server sends a random 16-byte salt, a random 16-byte session id and its key length, unencrypted. the client uses that key length.
3. both sides run PBKDF2-SHA256 on the password and salt to get a master key. HKDF-SHA256 then derives an encryption key and a MAC key from the master key, session id, key length and key generation.
4. the client sends an encrypted hello, and the server answers with one. either side closes the connection if it can't open the other's hello.
5. every message is one type byte and its body, encrypted with CBC and a fresh IV, then tagged with HMAC-SHA256 over the IV, the ciphertext, the sender's role and the frame's sequence number. the role and sequence number aren't sent, because each side counts frames itself.
6. each side sends an encrypted heartbeat every 5 seconds. a side that hears nothing for 15 seconds closes the connection and says so.
7. the key generation is the sequence number divided by 24, so each direction moves to new keys every 24 frames without any message to agree on it.

the byte layouts are in [architecture](docs/architecture/README.md).

## project structure

- `secure_p2p/cipher.py` derives the keys and encrypts, decrypts and tags each frame.
- `secure_p2p/protocol.py` turns messages into bytes and back, and splits files into chunks.
- `secure_p2p/channel.py` runs the handshake and sends and reads encrypted frames over one connection.
- `secure_p2p/discovery.py` announces the server on the local network and reads those announcements.
- `secure_p2p/peer.py` runs one side of a session and reports what happens to the window.
- `secure_p2p/chat_window.py`, `chat_log.py` and `theme.py` draw the window.
- `secure_p2p/audio.py` records and plays voice clips.
- `tests/` covers everything but the window. the session tests also cover the channel.

## troubleshooting

- **"the other side typed a different password. Still waiting..."** on the server, or **"the other side hung up, so the passwords probably don't match"** on the client. both people must type exactly the same password. the server keeps waiting, so only the client starts again.
- **the client keeps searching.** both computers must be on the same local network, and a firewall may be blocking UDP port 5001. type the server's IP instead.
- **"nobody is waiting there"** or **"no answer in time"**. start the server first, and check the IP and port. a server already in a chat gives the same message.
- **"nothing arrived for 15 seconds"** or **"the connection was lost"**. the network dropped or the other window closed. start both sides again. both people need the same version of the app.
- **a "Server error" naming the address or port.** another program holds the port. type a different port on both sides.
- **a firewall prompt.** allow Python to accept incoming connections on the server.
- **"Audio Error".** allow microphone access, or check that a microphone is plugged in.
- **"Message Too Long".** a text over about 128 KiB doesn't fit in one frame. split it or send it as a file. text sent with a file can be up to 64 KiB.

## test

```
pip install -r requirements-dev.txt
python -m unittest
ruff format --check .
ruff check .
```

the tests cover the cipher, tampered, replayed and reflected frames, rekeying while both sides send at once, a wrong password, slow or silent strangers, lost connections, oversized frames, the wire format, file chunking, WAV encoding, image previews of corrupt files, restarting a session on the same ports, typed addresses, and a real server and client that find each other over UDP on this machine. they don't open the window or touch the microphone or speakers. no CI runs on pull requests yet.

## documentation

- [architecture](docs/architecture/README.md)
- [coding standards](docs/standards/README.md)
