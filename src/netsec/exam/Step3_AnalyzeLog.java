package netsec.exam;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

public class Step3_AnalyzeLog {

    // ================= [THAY ĐỔI KHI THI] ĐƯỜNG DẪN FILE LOG ĐỀ BÀI =================
    public static final String LOG_FILE_PATH = "logs/_d14814ba328c4a9ba220c79c7ada710b_HTTP-log-1.csv";
    // ================================================================================

    public static void main(String[] args) {
        Path path = Path.of(LOG_FILE_PATH);
        if (!Files.exists(path)) {
            System.err.println("Không tìm thấy file log tại: " + path.toAbsolutePath());
            System.err.println("Hãy kiểm tra lại đường dẫn ở biến LOG_FILE_PATH!");
            return;
        }

        try {
            System.out.println("=================================================================");
            System.out.println("BÁO CÁO PHÂN TÍCH LOG MẠNG: " + path.getFileName());
            System.out.println("=================================================================");

            LogParser.ParseResult parsed = LogParser.readPackets(path, LogParser.DEFAULT_BASE_DATE);
            AttackDetector.AnalysisReport report = AttackDetector.analyzeAll(parsed.packets, parsed.ignoredLines);

            System.out.println("1. THỐNG KÊ TỔNG QUAN:");
            System.out.println("   - Tổng số dòng hợp lệ phân tích được: " + report.totalParsed);
            System.out.println("   - Số dòng không nhận dạng (bỏ qua):  " + report.ignoredLines.size()
                    + (report.ignoredLines.isEmpty() ? "" : " -> Dòng: " + report.ignoredLines));
            System.out.println("   - Khoảng thời gian quan sát:        " + report.timeStart + "  -->  " + report.timeEnd);

            System.out.println("\n2. TOP ĐỊA CHỈ NGUỒN (SOURCE IP):");
            printTopMap(report.topSources, 5);

            System.out.println("\n3. TOP ĐỊA CHỈ ĐÍCH (DESTINATION IP):");
            printTopMap(report.topDestinations, 5);

            System.out.println("\n4. PHÂN BỐ CỔNG ĐÍCH (DESTINATION PORTS):");
            printTopMap(report.topDstPorts, 10);

            System.out.println("\n5. PHÂN BỐ GIAO THỨC & CỜ TCP FLAGS:");
            System.out.println("   - Giao thức: " + report.protocolCounts);
            System.out.println("   - TCP Flags: " + report.flagCounts);

            System.out.println("\n=================================================================");
            System.out.println("6. DANH SÁCH CẢNH BÁO TẤN CÔNG PHÁT HIỆN ĐƯỢC (" + report.alerts.size() + " cảnh báo):");
            System.out.println("=================================================================");
            if (report.alerts.isEmpty()) {
                System.out.println("   Không có cảnh báo nào vượt ngưỡng cấu hình hiện tại.");
            } else {
                for (int i = 0; i < report.alerts.size(); i++) {
                    Alert a = report.alerts.get(i);
                    System.out.println("\n[CẢNH BÁO #" + (i + 1) + "] " + a);
                }
            }

            System.out.println("\n=================================================================");
            System.out.println("7. TÓM TẮT NHANH ĐỂ ĐIỀN VÀO Step2_SubmitAnswers.java:");
            System.out.println("=================================================================");
            for (Alert a : report.alerts) {
                System.out.printf("   * Loại: %-18s | Nguồn (Attacker): %-16s | Đích (Victim): %-16s | Port: %-6s | Số lượng: %d%n",
                        a.getCategory(),
                        a.getAttackerIp(),
                        a.getVictimIp(),
                        a.getTargetPort() != null ? a.getTargetPort() : "N/A",
                        a.getHitCount());
            }

        } catch (IOException e) {
            System.err.println("Lỗi đọc file log: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private static <K> void printTopMap(Map<K, Integer> map, int limit) {
        int count = 0;
        for (Map.Entry<K, Integer> e : map.entrySet()) {
            System.out.printf("   - %-25s : %d gói%n", e.getKey(), e.getValue());
            if (++count >= limit) break;
        }
    }

    // Gọi hàm này ở cuối main() của Step3_AnalyzeLog khi cần trả lời câu hỏi biến thể
    private static void runCustomQueries(java.util.List<Packet> packets) {
        System.out.println("\n=================================================================");
        System.out.println("8. TRUY VẤN TÙY BIẾN NHANH (SỬA ĐIỀU KIỆN BÊN DƯỚI KHI THI):");
        System.out.println("=================================================================");

        // [BIẾN THỂ A] Đếm số gói tin trong một khoảng thời gian cụ thể
        java.time.LocalDateTime fromTime = java.time.LocalDateTime.parse("2026-09-09T09:00:05");
        java.time.LocalDateTime toTime   = java.time.LocalDateTime.parse("2026-09-09T09:00:10");
        long countInRange = packets.stream()
                .filter(p -> !p.getTimestamp().isBefore(fromTime) && !p.getTimestamp().isAfter(toTime))
                .count();
        System.out.println("   - Số gói trong khoảng [" + fromTime + " -> " + toTime + "]: " + countInRange);

        // [BIẾN THỂ B] Tính tổng payload (byte) của toàn bộ log (hoặc lọc theo 1 IP nguồn)
        String targetSrcIp = "192.0.2.55"; // Đổi IP cần tính
        long totalBytesAll = packets.stream()
                .filter(p -> p.getLength() != null)
                .mapToLong(Packet::getLength)
                .sum();
        long totalBytesByIp = packets.stream()
                .filter(p -> p.getSrcHost().equals(targetSrcIp) && p.getLength() != null)
                .mapToLong(Packet::getLength)
                .sum();
        System.out.println("   - Tổng byte toàn bộ file log: " + totalBytesAll + " bytes");
        System.out.println("   - Tổng byte của IP " + targetSrcIp + ": " + totalBytesByIp + " bytes");
    }
}