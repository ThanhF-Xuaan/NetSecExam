package netsec.exam;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

public class ExamTcpClient {

    // ================= [THAY ĐỔI KHI THI] THÔNG TIN SERVER & SINH VIÊN =================
    public static final String SERVER_HOST = "127.0.0.1";      // IP hoặc tên máy server.exe in ra
    public static final int SERVER_PORT = 9999;                // Cổng server.exe in ra

    public static final String STUDENT_NAME = "HO_TEN_CUA_BAN"; // Họ tên của bạn
    public static final String STUDENT_ID = "MSV_CUA_BAN";     // Mã sinh viên của bạn
    // ===================================================================================

    private Socket connect() throws IOException {
        Socket socket = new Socket();
        socket.connect(new InetSocketAddress(SERVER_HOST, SERVER_PORT), 5000);
        System.out.println("[TCP] Đã kết nối tới " + SERVER_HOST + ":" + SERVER_PORT);
        return socket;
    }

    private void sendJson(OutputStream out, String jsonPayload) throws IOException {
        byte[] bytes = (jsonPayload + "\n").getBytes(StandardCharsets.UTF_8);
        out.write(bytes);
        out.flush();
        System.out.println("[TCP -> GỬI]: " + jsonPayload);
    }

    private String receiveResponse(Socket socket, InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[4096];

        socket.setSoTimeout(5000);
        try {
            int firstRead = in.read(chunk);
            if (firstRead == -1) return "";
            buffer.write(chunk, 0, firstRead);

            socket.setSoTimeout(500);
            while (true) {
                int n = in.read(chunk);
                if (n == -1) break;
                buffer.write(chunk, 0, n);
            }
        } catch (SocketTimeoutException ignored) {
        }

        String response = buffer.toString(StandardCharsets.UTF_8).trim();
        System.out.println("[TCP <- NHẬN]:\n" + response);
        return response;
    }

    /**
     * Dùng cho Bước 1: Gửi thông tin sinh viên và lưu đề bài/log server trả về
     */
    public String fetchTaskFromServer() throws IOException {
        try (Socket socket = connect();
             OutputStream out = socket.getOutputStream();
             InputStream in = socket.getInputStream()) {

            Map<String, Object> regData = new LinkedHashMap<>();
            regData.put("name", STUDENT_NAME);          // [THAY ĐỔI KHI THI] Tên key họ tên nếu đề quy định khác
            regData.put("student_id", STUDENT_ID);    // [THAY ĐỔI KHI THI] Tên key MSV nếu đề quy định khác

            sendJson(out, JsonHelper.toJsonObject(regData));
            String serverReply = receiveResponse(socket, in);

            Files.createDirectories(Path.of("logs"));
            Files.writeString(Path.of("logs", "server_response.txt"), serverReply, StandardCharsets.UTF_8);
            System.out.println("[OK] Đã lưu phản hồi đề bài vào: logs/server_response.txt");
            return serverReply;
        }
    }

    /**
     * Dùng cho Bước 2: Gửi kết quả 5 câu hỏi lên server để chấm điểm
     */
    public String submitAnswersToServer(Map<String, Object> answers, boolean includeStudentInfo) throws IOException {
        try (Socket socket = connect();
             OutputStream out = socket.getOutputStream();
             InputStream in = socket.getInputStream()) {

            Map<String, Object> payload = new LinkedHashMap<>();
            if (includeStudentInfo) {
                payload.put("name", STUDENT_NAME);
                payload.put("student_id", STUDENT_ID);
            }
            payload.putAll(answers);

            sendJson(out, JsonHelper.toJsonObject(payload));
            return receiveResponse(socket, in);
        }
    }
}