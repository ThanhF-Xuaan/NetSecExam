package netsec.exam;

import java.io.IOException;

public class Step1_GetTask {
    public static void main(String[] args) {
        System.out.println("=== BƯỚC 1: ĐĂNG KÝ THÔNG TIN & NHẬN ĐỀ BÀI ===");
        ExamTcpClient client = new ExamTcpClient();
        try {
            client.fetchTaskFromServer();
            System.out.println("\n-> Hãy mở file 'logs/server_response.txt' hoặc thư mục đề thi để xem 5 câu hỏi và file log!");
        } catch (IOException e) {
            System.err.println("Lỗi kết nối ở Bước 1: " + e.getMessage());
            e.printStackTrace();
        }
    }
}