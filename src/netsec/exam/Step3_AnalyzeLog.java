package netsec.exam;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

public class Step3_AnalyzeLog {

    // ================= [THAY ĐỔI KHI THI] ĐƯỜNG DẪN FILE LOG ĐỀ BÀI =================
    public static final String LOG_FILE_PATH = "logs/_d14814ba328c4a9ba220c79c7ada710b_HTTP-log-1.csv";

    // true = in chi tiết từng gói tin đã bóc tách (hữu ích khi đề hỏi từng dòng log)
    public static final boolean PRINT_PACKET_DETAILS = false;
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
            long distinctMacs = parsed.packets.stream()
                    .map(Packet::getSrcMac)
                    .filter(m -> m != null && !m.isEmpty())
                    .distinct()
                    .count();
            if (distinctMacs > 0) {
                System.out.println("   - Số địa chỉ MAC nguồn duy nhất:    " + distinctMacs);
            }

            System.out.println("\n2. TOP ĐỊA CHỈ NGUỒN (SOURCE IP):");
            printTopMap(report.topSources, 5);

            System.out.println("\n3. TOP ĐỊA CHỈ ĐÍCH (DESTINATION IP):");
            printTopMap(report.topDestinations, 5);

            System.out.println("\n4. PHÂN BỐ CỔNG ĐÍCH (DESTINATION PORTS):");
            printTopMap(report.topDstPorts, 10);

            System.out.println("\n5. PHÂN BỐ GIAO THỨC & CỜ TCP FLAGS:");
            System.out.println("   - Giao thức: " + report.protocolCounts);
            System.out.println("   - TCP Flags: " + report.flagCounts);
            printFlagMeanings(report.flagCounts);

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

            printApplicationDetails(parsed.packets);
            if (PRINT_PACKET_DETAILS) {
                printPacketDetails(parsed.packets);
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

    private static String describeTcpFlag(String flag) {
        switch (flag) {
            case "S":  return "SYN (Bắt đầu kết nối TCP)";
            case "S.": return "SYN/ACK (Chấp nhận & đồng bộ kết nối)";
            case ".":  return "ACK (Xác nhận / hoàn tất bắt tay 3 bước)";
            case "P.": return "PSH/ACK (Đẩy dữ liệu ứng dụng & xác nhận)";
            case "P":  return "PSH (Đẩy dữ liệu ứng dụng - Data Push)";
            case "F":  return "FIN (Đóng kết nối)";
            case "F.": return "FIN/ACK (Đóng kết nối & xác nhận)";
            case "R":  return "RST (Đặt lại hoặc từ chối kết nối)";
            case "R.": return "RST/ACK (Đặt lại hoặc từ chối kết nối & xác nhận)";
            case "U":  return "URG (Dữ liệu khẩn)";
            default:   return "";
        }
    }

    private static void printFlagMeanings(Map<String, Integer> flagCounts) {
        boolean hasKnown = flagCounts.keySet().stream().anyMatch(f -> !describeTcpFlag(f).isEmpty());
        if (!hasKnown) return;
        System.out.println("   - Ý nghĩa cờ xuất hiện:");
        for (String flag : flagCounts.keySet()) {
            String desc = describeTcpFlag(flag);
            if (!desc.isEmpty()) {
                System.out.printf("     * %-4s : %s%n", flag, desc);
            }
        }
    }

    private static void printApplicationDetails(java.util.List<Packet> packets) {
        java.util.List<Packet> dnsPkts = new java.util.ArrayList<>();
        java.util.List<Packet> httpReqPkts = new java.util.ArrayList<>();
        java.util.List<Packet> httpRespPkts = new java.util.ArrayList<>();
        for (Packet p : packets) {
            if (p.getDnsQuery() != null || p.getDnsAnswer() != null) dnsPkts.add(p);
            if (p.getHttpMethod() != null) httpReqPkts.add(p);
            if (p.getHttpStatus() != null) httpRespPkts.add(p);
        }
        if (dnsPkts.isEmpty() && httpReqPkts.isEmpty() && httpRespPkts.isEmpty()) return;

        System.out.println("\n=================================================================");
        System.out.println("8. CHI TIẾT ỨNG DỤNG (DNS & HTTP):");
        System.out.println("=================================================================");
        if (!dnsPkts.isEmpty()) {
            System.out.println("   [DNS] (" + dnsPkts.size() + " bản ghi):");
            for (Packet p : dnsPkts) {
                String info = p.getDnsQuery() != null ? "Query: " + p.getDnsQuery() : "";
                if (p.getDnsAnswer() != null) {
                    info += (info.isEmpty() ? "" : " | ") + "Answer IP: " + p.getDnsAnswer();
                }
                System.out.printf("   - Line %-4d | %s | %s -> %s | %s%n",
                        p.getLineNo(), p.getTimestamp(),
                        formatEndpoint(p.getSrcHost(), p.getSrcPort()),
                        formatEndpoint(p.getDstHost(), p.getDstPort()), info);
            }
            printDnsSessionTimeline(packets);
        }
        if (!httpReqPkts.isEmpty()) {
            System.out.println("   [HTTP Requests] (" + httpReqPkts.size() + " yêu cầu):");
            for (Packet p : httpReqPkts) {
                String ver = p.getHttpVersion() != null ? " " + p.getHttpVersion() : "";
                System.out.printf("   - Line %-4d | %s | %s -> %s | %s %s%s%n",
                        p.getLineNo(), p.getTimestamp(),
                        formatEndpoint(p.getSrcHost(), p.getSrcPort()),
                        formatEndpoint(p.getDstHost(), p.getDstPort()),
                        p.getHttpMethod(), p.getHttpPath(), ver);
            }
        }
        if (!httpRespPkts.isEmpty()) {
            System.out.println("   [HTTP Responses] (" + httpRespPkts.size() + " phản hồi):");
            for (Packet p : httpRespPkts) {
                System.out.printf("   - Line %-4d | %s | %s -> %s | %s%n",
                        p.getLineNo(), p.getTimestamp(),
                        formatEndpoint(p.getSrcHost(), p.getSrcPort()),
                        formatEndpoint(p.getDstHost(), p.getDstPort()),
                        p.getHttpStatus());
            }
        }
    }

    private static void printDnsSessionTimeline(java.util.List<Packet> rawPackets) {
        java.util.List<Packet> sorted = new java.util.ArrayList<>(rawPackets);
        sorted.sort(java.util.Comparator.comparing(Packet::getTimestamp));
        java.time.LocalDateTime prevQueryTime = null;
        int sessionNo = 0;

        for (int i = 0; i < sorted.size(); i++) {
            Packet q = sorted.get(i);
            if (q.getDnsQuery() == null) continue;
            sessionNo++;
            if (sessionNo == 1) {
                System.out.println("   [CHUỖI PHIÊN DNS -> KẾT NỐI & CHÊNH LỆCH THỜI GIAN]:");
            }

            String resolvedIp = findMatchingDnsAnswer(sorted, i, q);
            Packet firstConn = findFirstConnectionAfterDns(sorted, i, q, resolvedIp);

            String deltaText = "";
            if (prevQueryTime != null) {
                double sec = java.time.Duration.between(prevQueryTime, q.getTimestamp()).toMillis() / 1000.0;
                deltaText = String.format(" (+%.1fs so với truy vấn trước)", sec);
            }
            prevQueryTime = q.getTimestamp();

            String connText = firstConn == null ? "Không thấy kết nối TCP/HTTP tiếp theo"
                    : String.format("%s (srcPort: %s -> %s)",
                    firstConn.getTimestamp(),
                    firstConn.getSrcPort() != null ? firstConn.getSrcPort() : "-",
                    formatEndpoint(firstConn.getDstHost(), firstConn.getDstPort()));

            System.out.printf("   %d) %s -> IP: %s | DNS: %s%s | Kết nối: %s%n",
                    sessionNo, q.getDnsQuery(), resolvedIp != null ? resolvedIp : "N/A",
                    q.getTimestamp(), deltaText, connText);
        }
    }

    private static String findMatchingDnsAnswer(java.util.List<Packet> sorted, int startIdx, Packet q) {
        for (int j = startIdx + 1; j < sorted.size(); j++) {
            Packet a = sorted.get(j);
            if (a.getDnsAnswer() != null && a.getDstHost().equals(q.getSrcHost())
                    && (q.getSrcPort() == null || q.getSrcPort().equals(a.getDstPort()))) {
                return a.getDnsAnswer();
            }
        }
        return null;
    }

    private static Packet findFirstConnectionAfterDns(java.util.List<Packet> sorted, int startIdx, Packet q, String resolvedIp) {
        for (int k = startIdx + 1; k < sorted.size(); k++) {
            Packet c = sorted.get(k);
            if (!c.getSrcHost().equals(q.getSrcHost())) continue;
            if (!AttackDetector.isPureSyn(c) && c.getHttpMethod() == null) continue;
            boolean hostMatches = c.getDstHost().equalsIgnoreCase(q.getDnsQuery())
                    || (resolvedIp != null && resolvedIp.contains(c.getDstHost()));
            if (hostMatches) return c;
        }
        return null;
    }

    private static void printPacketDetails(java.util.List<Packet> packets) {
        System.out.println("\n=================================================================");
        System.out.println("9. CHI TIẾT TỪNG GÓI TIN ĐÃ BÓC TÁCH (" + packets.size() + " gói):");
        System.out.println("=================================================================");
        for (Packet p : packets) {
            String flagDesc = describeTcpFlag(p.getFlags());
            String flagText = p.getFlags().isEmpty() ? "-"
                    : (flagDesc.isEmpty() ? p.getFlags() : p.getFlags() + " (" + flagDesc + ")");
            String macText = (p.getSrcMac() != null && !p.getSrcMac().equalsIgnoreCase(p.getSrcHost()))
                    ? " | MAC: " + p.getSrcMac() + " -> " + (p.getDstMac() != null ? p.getDstMac() : "-")
                    : "";
            System.out.printf("   - Line %-4d | %s | %-4s | %s -> %s | Flags: %s | Len: %s%s%n",
                    p.getLineNo(), p.getTimestamp(), p.getProtocol(),
                    formatEndpoint(p.getSrcHost(), p.getSrcPort()),
                    formatEndpoint(p.getDstHost(), p.getDstPort()),
                    flagText, p.getLength() != null ? p.getLength() : "-", macText);
        }
    }

    private static String formatEndpoint(String host, Integer port) {
        return port != null ? host + ":" + port : host;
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