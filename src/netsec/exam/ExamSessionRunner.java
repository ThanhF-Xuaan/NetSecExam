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
import java.util.List;
import java.util.Map;
import java.util.Scanner;

public class ExamSessionRunner {

    // ================= [THAY ĐỔI KHI THI] THÔNG TIN SERVER & SINH VIÊN =================
    public static final String SERVER_HOST = "127.0.0.1";      // IP/tên máy server.exe in ra
    public static final int SERVER_PORT = 9999;                // Cổng server.exe in ra

    public static final String STUDENT_NAME = "HO_TEN_CUA_BAN"; // Họ tên của bạn
    public static final String STUDENT_ID = "MSV_CUA_BAN";     // Mã sinh viên của bạn

    // true = gửi kèm name & student_id trong gói nộp bài; false = chỉ gửi đúng 5 key đáp án
    public static final boolean INCLUDE_STUDENT_INFO_ON_SUBMIT = true;
    // ===================================================================================

    public static void main(String[] args) {
        Path answersFile = Path.of("logs", "answers.txt");

        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(SERVER_HOST, SERVER_PORT), 5000);
            OutputStream out = socket.getOutputStream();
            InputStream in = socket.getInputStream();
            System.out.println("[TCP] Đã mở kết nối duy trì tới " + SERVER_HOST + ":" + SERVER_PORT);

            // BƯỚC 1: Gửi thông tin sinh viên đăng ký
            Map<String, Object> regData = new LinkedHashMap<>();
            regData.put("name", STUDENT_NAME);          // [THAY ĐỔI KHI THI] Đổi tên key nếu đề yêu cầu khác
            regData.put("student_id", STUDENT_ID);    // [THAY ĐỔI KHI THI] Đổi tên key nếu đề yêu cầu khác

            sendJson(out, JsonHelper.toJsonObject(regData));
            String taskReply = receiveResponse(socket, in);

            Files.createDirectories(Path.of("logs"));
            Files.writeString(Path.of("logs", "server_response.txt"), taskReply, StandardCharsets.UTF_8);

            // Tạo sẵn file template logs/answers.txt để bạn điền đáp án trong lúc giữ kết nối
            String template =
                    "# Điền đáp án theo dạng key=value (mỗi câu 1 dòng). Số nguyên tự động nhận diện.\n" +
                            "q1=SYN_FLOOD\n" +
                            "q2=192.0.2.55\n" +
                            "q3=10.10.20.10\n" +
                            "q4=80\n" +
                            "q5=25\n";
            Files.writeString(answersFile, template, StandardCharsets.UTF_8);

            System.out.println("\n=================================================================");
            System.out.println("[ĐANG GIỮ KẾT NỐI TCP] Đề bài đã lưu tại: logs/server_response.txt");
            System.out.println("1. Hãy chạy Step3_AnalyzeLog để lấy kết quả phân tích.");
            System.out.println("2. Mở file 'logs/answers.txt', sửa lại key và đáp án 5 câu rồi bấm Ctrl+S.");
            System.out.println("3. Quay lại đây và nhấn phím ENTER để nộp bài trên chính kết nối này...");
            System.out.println("=================================================================");

            new Scanner(System.in).nextLine();

            // BƯỚC 2: Đọc đáp án từ logs/answers.txt và gửi trên CÙNG Socket đang mở
            Map<String, Object> submitPayload = new LinkedHashMap<>();
            if (INCLUDE_STUDENT_INFO_ON_SUBMIT) {
                submitPayload.put("name", STUDENT_NAME);
                submitPayload.put("student_id", STUDENT_ID);
            }
            submitPayload.putAll(loadAnswersFromFile(answersFile));

            sendJson(out, JsonHelper.toJsonObject(submitPayload));
            receiveResponse(socket, in);
            System.out.println("[TCP] Hoàn tất phiên thi và đóng kết nối.");

        } catch (Exception e) {
            System.err.println("Lỗi trong phiên làm việc TCP: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private static Map<String, Object> loadAnswersFromFile(Path file) throws IOException {
        Map<String, Object> map = new LinkedHashMap<>();
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        for (String raw : lines) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#") || !line.contains("=")) continue;
            int eq = line.indexOf('=');
            String key = line.substring(0, eq).trim();
            String val = line.substring(eq + 1).trim();

            // Nếu giá trị là số nguyên thuần túy (và không bắt đầu bằng 0 như "0123") -> gửi dạng số
            if (val.matches("-?\\d+") && !(val.length() > 1 && val.startsWith("0"))) {
                map.put(key, Long.parseLong(val));
            } else {
                // Nếu bạn cố tình bọc "..." để ép kiểu chuỗi, bỏ ngoặc kép ngoài cùng
                if (val.startsWith("\"") && val.endsWith("\"") && val.length() >= 2) {
                    val = val.substring(1, val.length() - 1);
                }
                map.put(key, val);
            }
        }
        return map;
    }

    private static void sendJson(OutputStream out, String json) throws IOException {
        out.write((json + "\n").getBytes(StandardCharsets.UTF_8));
        out.flush();
        System.out.println("[TCP -> GỬI]: " + json);
    }

    private static String receiveResponse(Socket socket, InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        socket.setSoTimeout(5000);
        try {
            int first = in.read(chunk);
            if (first == -1) return "";
            buffer.write(chunk, 0, first);
            socket.setSoTimeout(500);
            while (true) {
                int n = in.read(chunk);
                if (n == -1) break;
                buffer.write(chunk, 0, n);
            }
        } catch (SocketTimeoutException ignored) {
        }
        String res = buffer.toString(StandardCharsets.UTF_8).trim();
        System.out.println("[TCP <- NHẬN]:\n" + res);
        return res;
    }
}