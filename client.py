import os
import socket
import struct
import threading
from cryptography.exceptions import InvalidSignature
from crypto_engine import HybridCryptoEngine, verify_server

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
            print(f"[Server]: {crypto.decrypt_message(data)}")
    except Exception as e:
        print(f"\n[!] Error: {type(e).__name__}")
    print("\n[*] Connection closed. Press Enter to exit.")


def main():
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(("127.0.0.1", 5000))
    print("[+] Connected to QRHMP server")

    crypto = HybridCryptoEngine()
    server_x_pub = recv_msg(client)
    server_pq_pub = recv_msg(client)
    signature = recv_msg(client)
    try:
        verify_server(os.path.join(HERE, "server_public.key"),
                      signature, server_x_pub, server_pq_pub)
    except InvalidSignature:
        print("[!] Fake server detected! Connection refused.")
        client.close()
        return
    print("[OK] Server identity verified (ML-DSA-65)")
    x_pub, pq_ciphertext = crypto.client_handshake(server_x_pub, server_pq_pub)
    send_msg(client, x_pub)
    send_msg(client, pq_ciphertext)
    print(f"[OK] Hybrid handshake done. Key: {crypto.session_key.hex()[:16]}...")
    print("Type a message and press Enter (exit to quit)")

    threading.Thread(target=receive_loop, args=(client, crypto), daemon=True).start()
    try:
        while True:
            msg = input()
            if msg == "exit":
                break
            send_msg(client, crypto.encrypt_message(msg))
    except (OSError, EOFError, KeyboardInterrupt):
        pass
    client.close()


if __name__ == "__main__":
    main()
