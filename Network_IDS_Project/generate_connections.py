
import socket

print("Starting connection test...")

for i in range(10):
    try:
        s = socket.create_connection(
            ("127.0.0.1", 8080),
            timeout=3
        )

        request = (
            b"GET / HTTP/1.0\r\n"
            b"Host: localhost\r\n"
            b"\r\n"
        )

        s.sendall(request)
        s.recv(1024)
        s.close()

        print(f"Connection {i + 1} successful")

    except Exception as error:
        print("Connection failed:", error)

print("Test completed.")
