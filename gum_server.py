import json
import os
import socket
import struct
import threading
import time
from typing import Callable

class TcpClient:
    def __init__(self, host, port, on_message_received=None):
        """
        :param host: 服务器地址
        :param port: 服务器端口
        :param on_message_received: 收到消息时的回调函数，签名 func(message: str)
        """
        self.host = host
        self.port = port
        self.on_message_received = on_message_received

        self.sock = None
        self.receive_thread = None
        self.running = False
        self.lock = threading.Lock()

    def connect(self):
        """连接服务器并启动接收线程"""
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect((self.host, self.port))
            print(f"✅ Connected to {self.host}:{self.port}")

            self.running = True
            self.receive_thread = threading.Thread(target=self._receive_loop, daemon=True)
            self.receive_thread.start()

            return True
        except Exception as e:
            print(f"❌ Failed to connect: {e}")
            self.close()
            return False

    def send_message(self, message: str):
        """发送带4字节长度头的消息"""
        if not self.sock:
            print("❌ Not connected")
            return False

        try:
            msg_bytes = message.encode('utf-8')
            msg_len = len(msg_bytes)
            len_header = struct.pack('>I', msg_len)  # 网络序 uint32

            with self.lock:
                if not self.sock:
                    return False
                self.sock.sendall(len_header + msg_bytes)
            return True
        except Exception as e:
            print(f"❌ Send failed: {e}")
            self.close()
            return False

    def _receive_loop(self):
        """后台持续接收消息的线程"""
        print("🔁 Receive thread started")
        while self.running:
            try:
                # 接收4字节长度头
                len_header = self._recv_all(4)
                if len_header is None:
                    break

                msg_len = struct.unpack('>I', len_header)[0]
                if msg_len > 1024 * 1024:
                    print("❌ Message too large, disconnecting")
                    break

                # 接收消息体
                msg_body = self._recv_all(msg_len)
                if msg_body is None:
                    break

                message = msg_body.decode('utf-8')
                # 调用回调函数（在接收线程中执行）
                if self.on_message_received:
                    try:
                        self.on_message_received(message)
                    except Exception as e:
                        print(f"⚠️ Callback error: {e}")

            except Exception as e:
                if self.running:
                    print(f"❌ Receive error: {e}")
                break

        print("🛑 Receive thread ended")
        self.close()

    def _recv_all(self, n):
        """接收 exactly n 字节，失败返回 None"""
        data = b''
        while len(data) < n and self.running:
            try:
                packet = self.sock.recv(n - len(data))
                if not packet:
                    return None
                data += packet
            except Exception:
                return None
        return data if len(data) == n else None

    def close(self):
        """关闭连接，停止线程"""
        self.running = False

        with self.lock:
            if self.sock:
                try:
                    self.sock.shutdown(socket.SHUT_RDWR)
                except:
                    pass
                try:
                    self.sock.close()
                except:
                    pass
                self.sock = None

        if self.receive_thread and self.receive_thread.is_alive():
            self.receive_thread.join(timeout=2)

        print("🔌 Connection closed")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()


class FileMonitor:
    def __init__(self, file_path: str, callback: Callable, interval: float = 1.0):
        """
        初始化文件监控器
        :param file_path: 要监控的文件路径
        :param callback: 文件修改时触发的回调函数
        :param interval: 检查间隔（秒），默认 1 秒
        """
        self.file_path = file_path
        self.callback = callback
        self.interval = interval
        self.last_modified = None
        self.last_content = None  # 用于去重
        self.thread = None
        self.running = False

    def _monitor(self):
        """监控循环（运行在子线程中）"""
        try:
            self.last_modified = os.path.getmtime(self.file_path)
            # 读取初始内容用于去重
            with open(self.file_path, 'r', encoding='utf-8') as f:
                self.last_content = f.read()
            print(f"[监控线程] ✅ 开始监控文件: {self.file_path}")
        except FileNotFoundError:
            print(f"[监控线程] ❌ 文件不存在: {self.file_path}")
            return
        except Exception as e:
            print(f"[监控线程] ❌ 初始化读取失败: {e}")
            return

        while self.running:
            try:
                current_modified = os.path.getmtime(self.file_path)
                if current_modified != self.last_modified:
                    self.last_modified = current_modified

                    # 读取新内容
                    with open(self.file_path, 'r', encoding='utf-8') as f:
                        current_content = f.read()

                    # 内容去重：只有内容变化才发送
                    if current_content != self.last_content:
                        self.last_content = current_content
                        # 触发回调（在子线程中执行）
                        self.callback(self.file_path, current_modified, current_content)
                    else:
                        print("📄 文件时间戳变化，但内容未变，跳过发送。")

                time.sleep(self.interval)
            except FileNotFoundError:
                print("[监控线程] ❌ 文件被删除或移动，停止监控。")
                break
            except Exception as e:
                print(f"[监控线程] ⚠️ 监控异常: {e}")

    def start(self):
        """启动监控线程"""
        if self.running:
            print("[主线程] ⚠️ 监控已在运行")
            return

        self.running = True
        self.thread = threading.Thread(target=self._monitor, daemon=True)
        self.thread.start()
        print("[主线程] 🚀 文件监控线程已启动")

    def stop(self):
        """停止监控"""
        self.running = False
        if self.thread:
            self.thread.join(timeout=2)
        print("[主线程] 🛑 文件监控已停止")


# ========================
# 使用示例：带接收线程 + 回调 + 文件内容发送
# ========================
def handle_message(message: str):
    """收到消息时的回调函数"""
    print(f"🔔 [Callback] Handling message: {message}")
    # 可以在这里回复
    if "ping" in message.lower():
        client.send_message("pong!")


# ✅ 修改重点：增加 content 参数，并发送文件内容
def on_file_changed(file_path: str, modified_time: float, content: str):
    print(f"📢 文件 {file_path} 在 {time.ctime(modified_time)} 被修改")
    # 发送文件内容到服务器
    reload_js_cmd = {
        "cmd": "reload_js",
        "js_content": content
    }
    js_cmd = json.dumps(reload_js_cmd)
    success = client.send_message(js_cmd)
    if success:
        print("✅ js脚本已发送")
    else:
        print("❌ 发送失败，可能连接已断开")


if __name__ == "__main__":
#     HOST = "192.168.104.63"
    HOST = "127.0.0.1"
    PORT = 9090
    os.system("adb forward tcp:9090 tcp:9090")



    # 创建客户端
    client = TcpClient(HOST, PORT, on_message_received=handle_message)

    if not client.connect():
        exit(1)

    # 创建监控器，绑定回调函数（现在支持发送内容）
    monitor = FileMonitor("_agent.js", on_file_changed, interval=0.5)
    monitor.start()

    with open("_agent.js", "r") as f:
        js_content = f.read()
        reload_js_cmd = {
            "cmd": "reload_js",
            "js_content": js_content
        }
        js_cmd = json.dumps(reload_js_cmd)
        client.send_message(js_cmd)

    try:
        # 主线程保持运行
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("\n🛑 Interrupted by user")

    finally:
        monitor.stop()
        client.close()