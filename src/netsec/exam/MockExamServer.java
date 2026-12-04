// Máy chủ giả lập tại máy để test luồng gửi/nhận

package netsec.exam;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

public class MockExamServer {
    public static final int PORT = 9999;

    public static void main(String[] args) {
        System.out.println("=== MOCK EXAM SERVER ĐANG CHẠY ===");
        System.out.println("Địa chỉ máy: 127.0.0.1 | Cổng: " + PORT);
        System.out.println("Đang chờ sinh viên kết nối TCP...\n");

        try (ServerSocket serverSocket = new ServerSocket(PORT)) {
            while (true) {
                Socket client = serverSocket.accept();
                System.out.println("[SERVER] Có kết nối mới từ: " + client.getRemoteSocketAddress());

                // Xử lý từng client trên luồng riêng
                new Thread(() -> handleClient(client)).start();
            }
        } catch (IOException e) {
            System.err.println("Lỗi khởi tạo MockServer: " + e.getMessage());
        }
    }

    private static void handleClient(Socket client) {
        try (client;
             InputStream in = client.getInputStream();
             OutputStream out = client.getOutputStream()) {

            byte[] buf = new byte[4096];
            int n = in.read(buf);
            if (n == -1) return;

            String firstMsg = new String(buf, 0, n, StandardCharsets.UTF_8).trim();
            System.out.println("[SERVER <- NHẬN LẦN 1]: " + firstMsg);

            // Nếu gói tin đầu tiên chưa có đáp án q1 -> đây là bước đăng ký sinh viên
            if (!firstMsg.contains("\"q1\"")) {
                String taskResponse = "{\n" +
                        "  \"status\": \"OK\",\n" +
                        "  \"message\": \"Xác thực sinh viên thành công. Hãy phân tích file network_attack_sample.log\",\n" +
                        "  \"log_file\": \"network_attack_sample.log\",\n" +
                        "  \"questions\": [\n" +
                        "    \"q1: Hình thức tấn công làm ngập kết nối TCP là gì?\",\n" +
                        "    \"q2: Địa chỉ IP nguồn thực hiện tấn công SYN flood?\",\n" +
                        "    \"q3: Địa chỉ IP máy chủ đích bị tấn công?\",\n" +
                        "    \"q4: Cổng dịch vụ bị tấn công SYN flood?\",\n" +
                        "    \"q5: Tổng số gói tin SYN tấn công ghi nhận được?\"\n" +
                        "  ],\n" +
                        "  \"submit_format\": {\"q1\": \"...\", \"q2\": \"...\", \"q3\": \"...\", \"q4\": 0, \"q5\": 0}\n" +
                        "}\n";
                out.write(taskResponse.getBytes(StandardCharsets.UTF_8));
                out.flush();
                System.out.println("[SERVER -> ĐÃ GỬI ĐỀ BÀI 5 CÂU HỎI]\n");

                // Chờ tiếp nếu client nộp bài trên cùng 1 socket
                int m = in.read(buf);
                if (m != -1) {
                    String submitMsg = new String(buf, 0, m, StandardCharsets.UTF_8).trim();
                    System.out.println("[SERVER <- NHẬN BÀI NỘP]: " + submitMsg);
                    String gradeReply = "{\"status\": \"SUBMITTED\", \"score\": \"5/5\", \"message\": \"Ghi nhận bài làm thành công!\"}\n";
                    out.write(gradeReply.getBytes(StandardCharsets.UTF_8));
                    out.flush();
                }
            } else {
                // Trường hợp client mở socket mới để nộp bài
                System.out.println("[SERVER <- NHẬN BÀI NỘP (SOCKET MỚI)]: " + firstMsg);
                String gradeReply = "{\"status\": \"SUBMITTED\", \"score\": \"5/5\", \"message\": \"Ghi nhận bài làm thành công!\"}\n";
                out.write(gradeReply.getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
        } catch (IOException e) {
            System.out.println("[SERVER] Client đã ngắt kết nối.");
        }
    }
}