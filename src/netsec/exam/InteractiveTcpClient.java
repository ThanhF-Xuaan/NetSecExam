package netsec.exam;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Scanner;

public class InteractiveTcpClient {

    // ================= [THAY ĐỔI KHI THI] THÔNG TIN SERVER & SINH VIÊN =================
    public static final String SERVER_HOST = "127.0.0.1";      // IP/tên máy server.exe in ra
    public static final int SERVER_PORT = 9999;                // Cổng server.exe in ra

    public static final String STUDENT_NAME = "HO_TEN_CUA_BAN"; // Họ tên của bạn
    public static final String STUDENT_ID = "MSV_CUA_BAN";     // Mã sinh viên của bạn
    // ===================================================================================

    public static void main(String[] args) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(SERVER_HOST, SERVER_PORT), 5000);
            OutputStream out = socket.getOutputStream();
            InputStream in = socket.getInputStream();

            Files.createDirectories(Path.of("logs"));
            Path streamFile = Path.of("logs", "server_stream.txt");
            Files.writeString(streamFile, "", StandardCharsets.UTF_8);

            System.out.println("=== ĐÃ KẾT NỐI TCP TƯƠNG TÁC TỚI " + SERVER_HOST + ":" + SERVER_PORT + " ===");
            System.out.println("Hướng dẫn lệnh nhanh trong Console:");
            System.out.println("  - Gõ bất kỳ chuỗi / JSON / mảng [...] / đáp án lẻ rồi Enter để gửi thẳng");
            System.out.println("  - Gõ :reg                -> Gửi nhanh JSON đăng ký (name + student_id)");
            System.out.println("  - Gõ :submit             -> Đọc logs/answers.txt, đóng gói JSON và gửi");
            System.out.println("  - Gõ :sendfile <path>    -> Gửi toàn bộ nội dung 1 file (vd: :sendfile logs/report.json)");
            System.out.println("  - Gõ :exit               -> Đóng kết nối và thoát\n");

            // LUỒNG 1 (NỀN): Liên tục nhận mọi thứ server gửi về và lưu vào logs/server_stream.txt
            Thread receiver = new Thread(() -> {
                byte[] buf = new byte[8192];
                try {
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        String text = new String(buf, 0, n, StandardCharsets.UTF_8);
                        System.out.print("\n[SERVER GỬI VỀ]:\n" + text + "\n> ");
                        Files.writeString(streamFile, text, StandardCharsets.UTF_8, StandardOpenOption.APPEND);
                    }
                    System.out.println("\n[THÔNG BÁO] Server đã đóng kết nối.");
                } catch (IOException e) {
                    if (!socket.isClosed()) {
                        System.out.println("\n[THÔNG BÁO] Mất kết nối từ server: " + e.getMessage());
                    }
                }
            });
            receiver.setDaemon(true);
            receiver.start();

            // LUỒNG 2 (CHÍNH): Đọc lệnh từ bàn phím Console và gửi qua TCP
            Scanner scanner = new Scanner(System.in, StandardCharsets.UTF_8);
            System.out.print("> ");
            while (scanner.hasNextLine()) {
                String input = scanner.nextLine();
                if (input.trim().equalsIgnoreCase(":exit")) {
                    break;
                } else if (input.trim().equalsIgnoreCase(":reg")) {
                    Map<String, Object> reg = new LinkedHashMap<>();
                    reg.put("name", STUDENT_NAME);
                    reg.put("student_id", STUDENT_ID);
                    sendRaw(out, JsonHelper.toJsonObject(reg));
                } else if (input.trim().equalsIgnoreCase(":submit")) {
                    Map<String, Object> ans = loadAnswers(Path.of("logs", "answers.txt"));
                    sendRaw(out, JsonHelper.toJsonObject(ans));
                } else if (input.trim().startsWith(":sendfile ")) {
                    String filePath = input.trim().substring(":sendfile ".length()).trim();
                    sendFile(out, Path.of(filePath));
                } else {
                    // Gửi nguyên văn bất cứ thứ gì bạn nhập (chuỗi thuần, JSON mảng, từng câu lẻ...)
                    sendRaw(out, input);
                }
                System.out.print("> ");
            }
        } catch (Exception e) {
            System.err.println("Lỗi kết nối TCP: " + e.getMessage());
        }
    }

    private static void sendRaw(OutputStream out, String text) throws IOException {
        byte[] data = (text + "\n").getBytes(StandardCharsets.UTF_8);
        out.write(data);
        out.flush();
        System.out.println("[ĐÃ GỬI]: " + text);
    }

    private static void sendFile(OutputStream out, Path filePath) throws IOException {
        if (!Files.exists(filePath)) {
            System.err.println("[LỖI] Không tìm thấy file: " + filePath.toAbsolutePath());
            return;
        }
        byte[] fileBytes = Files.readAllBytes(filePath);
        out.write(fileBytes);
        // Đảm bảo kết thúc bằng xuống dòng nếu file chưa có
        if (fileBytes.length == 0 || fileBytes[fileBytes.length - 1] != '\n') {
            out.write('\n');
        }
        out.flush();
        System.out.println("[ĐÃ GỬI FILE]: " + filePath + " (" + fileBytes.length + " bytes)");
    }

    private static Map<String, Object> loadAnswers(Path file) throws IOException {
        Map<String, Object> map = new LinkedHashMap<>();
        if (!Files.exists(file)) return map;
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        for (String raw : lines) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#") || !line.contains("=")) continue;
            int eq = line.indexOf('=');
            String key = line.substring(0, eq).trim();
            String val = line.substring(eq + 1).trim();
            if (val.matches("-?\\d+") && !(val.length() > 1 && val.startsWith("0"))) {
                map.put(key, Long.parseLong(val));
            } else {
                if (val.startsWith("\"") && val.endsWith("\"") && val.length() >= 2) {
                    val = val.substring(1, val.length() - 1);
                }
                map.put(key, val);
            }
        }
        return map;
    }
}

/*
 * Bảng áp dụng nhanh cho các tình huống bất ngờ của server.exe:
 *
 * 1. Gửi không phải dạng JSON Map (VD: mảng JSON ["SYN_FLOOD", "192.0.2.55", "10.10.20.10", 80, 25]
 *    hoặc chuỗi thuần "HO_TEN_CUA_BAN - MSV_CUA_BAN"):
 *    -> Gõ trực tiếp chuỗi/mảng đó vào dấu nhắc `>` rồi nhấn Enter để gửi nguyên văn.
 *
 * 2. Gửi từng lần / Hỏi đáp từng câu (VD: server hỏi "Nhap ten:" -> gửi tên -> hỏi "Cau 1:" -> gửi đáp án câu 1...):
 *    -> Do luồng nhận chạy nền in câu hỏi lên Console, bạn chỉ việc gõ từng đáp án vào dấu nhắc `>` rồi nhấn Enter.
 *
 * 3. Server gửi thẳng nội dung file log qua TCP (thay vì có sẵn file trong thư mục):
 *    -> Mọi dữ liệu server gửi về được tự động ghi nối tiếp vào `logs/server_stream.txt`.
 *       Mở file này, xóa phần lời chào/câu hỏi ở đầu hoặc cuối (nếu có) rồi trỏ `Step3_AnalyzeLog` vào đọc.
 *
 * 4. Server yêu cầu gửi nguyên một file lên (VD: file kết quả .json hoặc .txt):
 *    -> Đặt file vào `logs/`, sau đó gõ lệnh `:sendfile logs/ten_file.json` tại dấu nhắc `>` và nhấn Enter.
 */