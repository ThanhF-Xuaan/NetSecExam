// Lớp mô hình cảnh báo tấn công
package netsec.exam;

import java.util.ArrayList;
import java.util.List;

//Lưu thông tin cảnh báo theo chuẩn của bài thực hành
// (severity, category, title, description, evidence, recommendation)
// kèm các trường trích xuất nhanh (attackerIp, victimIp, targetPort, hitCount)
// để điền thẳng vào 5 câu hỏi nộp bài
public class Alert {
    private String severity;           // "HIGH", "MEDIUM", "LOW"
    private String category;           // "SYN_FLOOD", "PORT_SCAN", "ICMP_FLOOD", "BRUTE_FORCE"...
    private String title;
    private String description;
    private List<String> evidence;     // Danh sách dòng log bằng chứng
    private String recommendation;

    // Trường hỗ trợ lấy nhanh đáp án cho 5 câu hỏi thi
    private String attackerIp;
    private String victimIp;
    private Integer targetPort;
    private int hitCount;

    public Alert(String severity, String category, String title, String description,
                 List<String> evidence, String recommendation) {
        this.severity = severity;
        this.category = category;
        this.title = title;
        this.description = description;
        this.evidence = evidence != null ? evidence : new ArrayList<>();
        this.recommendation = recommendation;
    }

    public Alert withTargetInfo(String attackerIp, String victimIp, Integer targetPort, int hitCount) {
        this.attackerIp = attackerIp;
        this.victimIp = victimIp;
        this.targetPort = targetPort;
        this.hitCount = hitCount;
        return this;
    }

    public String getSeverity() { return severity; }
    public String getCategory() { return category; }
    public String getTitle() { return title; }
    public String getDescription() { return description; }
    public List<String> getEvidence() { return evidence; }
    public String getRecommendation() { return recommendation; }
    public String getAttackerIp() { return attackerIp; }
    public String getVictimIp() { return victimIp; }
    public Integer getTargetPort() { return targetPort; }
    public int getHitCount() { return hitCount; }

    @Override
    public String toString() {
        return String.format("[%s] %s - %s | Nguồn: %s -> Đích: %s:%s (Số lượng: %d)\n  Mô tả: %s\n  Bằng chứng mẫu: %s",
                severity, category, title,
                attackerIp != null ? attackerIp : "N/A",
                victimIp != null ? victimIp : "N/A",
                targetPort != null ? targetPort : "-",
                hitCount,
                description,
                evidence.isEmpty() ? "Không có" : evidence.get(0));
    }
}