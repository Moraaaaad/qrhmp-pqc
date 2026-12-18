import os
import socket
import struct
import threading
from crypto_engine import HybridCryptoEngine, load_or_create_identity

HERE = os.path.dirname(os.path.abspath(__file__))


def send_msg(sock, data):
    sock.sendall(struct.pack(">I", len(data)) + data)


def recvall(sock, n):
    data = bytearray()
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            return None
        data.extend(packet)
    return bytes(data)


def recv_msg(sock):
    header = recvall(sock, 4)
    if header is None:
        return None
    return recvall(sock, struct.unpack(">I", header)[0])


def receive_loop(sock, crypto):
    """بيستقبل الرسائل في الخلفية، فالطرفين يقدروا يبعتوا في أي وقت"""
    try:
        while True:
            data = recv_msg(sock)
            if data is None:
                break
            print(f"\n[Encrypted]: {data.hex()[:40]}...")
            print(f"[Client]: {crypto.decrypt_message(data)}")
    except Exception as e:
        print(f"\n[!] Error: {type(e).__name__}")
    print("\n[*] Connection closed. Press Enter to exit.")


def main():
    identity = load_or_create_identity(
        os.path.join(HERE, "server_identity.key"),
        os.path.join(HERE, "server_public.key"))
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 5000))
    server.listen(1)
    print("[*] Server listening on 127.0.0.1:5000 ...")
    conn, addr = server.accept()
    print(f"[+] Connected by {addr}")

    crypto = HybridCryptoEngine()
    x_pub, pq_pub = crypto.get_public_keys()
    send_msg(conn, x_pub)
    send_msg(conn, pq_pub)
    send_msg(conn, crypto.sign_public_keys(identity))
    crypto.server_handshake(recv_msg(conn), recv_msg(conn))
    print(f"[OK] Hybrid handshake done. Key: {crypto.session_key.hex()[:16]}...")
    print("Type a message and press Enter (exit to quit)")

    threading.Thread(target=receive_loop, args=(conn, crypto), daemon=True).start()
    try:
        while True:
            msg = input()
            if msg == "exit":
                break
            send_msg(conn, crypto.encrypt_message(msg))
    except (OSError, EOFError, KeyboardInterrupt):
        pass
    conn.close()
    server.close()


if __name__ == "__main__":
    main()
