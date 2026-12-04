package netsec.exam;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

public class Step2_SubmitAnswers {
    public static void main(String[] args) {
        System.out.println("=== BƯỚC 2: NỘP KẾT QUẢ 5 CÂU LÊN SERVER ===");

        // [THAY ĐỔI KHI THI] true = gửi kèm name & student_id trong gói nộp bài
        //                    false = chỉ gửi đúng 5 key đáp án bên dưới
        boolean includeStudentInfo = true;

        // [THAY ĐỔI KHI THI] Điền đúng tên key và giá trị đáp án 5 câu theo format đề bài
        // Lưu ý: Chuỗi đặt trong "...", số nguyên viết trực tiếp không ngoặc kép
        Map<String, Object> answers = new LinkedHashMap<>();
        answers.put("q1", "SYN_FLOOD");       // [THAY ĐỔI KHI THI]
        answers.put("q2", "192.0.2.55");      // [THAY ĐỔI KHI THI]
        answers.put("q3", "10.10.20.10");     // [THAY ĐỔI KHI THI]
        answers.put("q4", 80);                // [THAY ĐỔI KHI THI]
        answers.put("q5", 25);                // [THAY ĐỔI KHI THI]

        ExamTcpClient client = new ExamTcpClient();
        try {
            client.submitAnswersToServer(answers, includeStudentInfo);
        } catch (IOException e) {
            System.err.println("Lỗi kết nối ở Bước 2: " + e.getMessage());
            e.printStackTrace();
        }
    }
}