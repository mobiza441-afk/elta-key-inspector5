วิธีเปิดบน Replit
1. สร้าง Repl แบบ Python
2. อัปโหลดไฟล์ทั้งหมดใน ZIP โดยคงโฟลเดอร์ static ไว้
3. เปิด Shell แล้วรัน: pip install -r requirements.txt
4. รัน: uvicorn main:app --host 0.0.0.0 --port 8000
5. เปิดหน้าเว็บ (Webview)

หมายเหตุ: เวอร์ชันนี้รับเฉพาะ auth.platorelay.com และตรวจข้อมูลที่เซิร์ฟเวอร์ส่งกลับมาเท่านั้น
ไม่รัน JavaScript, ไม่กด CAPTCHA, ไม่ข้าม login/payment/timer และไม่รับประกันว่าจะค้นพบ Key
ก่อนนำขึ้นใช้งานสาธารณะควรเพิ่ม rate limit, logging ที่ไม่เก็บ query ลับ และระบบป้องกัน SSRF ระดับโครงสร้างพื้นฐาน
