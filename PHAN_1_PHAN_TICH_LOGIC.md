# Phan 1 - Phan tich logic InsecureTokenService

## 1. Tong quan doan code

`InsecureTokenService` la lop minh hoa viec tao va xac thuc JWT Access Token bang thuat toan HS256. Luong xu ly chinh gom:

- `HARDCODED_SECRET_KEY`: khoa bi mat dung de ky va xac thuc token.
- `ACCESS_TOKEN_EXPIRATION_DAYS`: thoi gian song cua access token, dang duoc dat la 30 ngay.
- `getSigningKey()`: chuyen chuoi secret key thanh khoa HMAC de dung cho HS256.
- `generateAccessToken(String username)`: tao JWT co `subject` la ten nguoi dung, co thoi diem phat hanh va thoi diem het han.
- `validateToken(String token)`: kiem tra token co duoc ky bang dung khoa va con hieu luc hay khong.
- `main()`: tao token hop le, tao token gia mao, va minh hoa rui ro khi khoa bi mat bi lo.

Ve mat y tuong, JWT duoc tao ra dung quy trinh co ban: gan subject, issued time, expiration time, sau do ky bang secret key. Tuy nhien, cach quan ly khoa va thoi gian het han trong doan code co hai loi bao mat nghiem trong.

## 2. Lo hong 1: HARDCODED_SECRET_KEY

Trong code ban dau, secret key duoc khai bao truc tiep:

```java
private static final String HARDCODED_SECRET_KEY = "ThisIsAVerySecretKeyButItsHardcodedAndTooShort";
```

Day la loi nghiem trong vi secret key la thanh phan quyet dinh tinh toan ven cua JWT. Voi HS256, cung mot khoa bi mat duoc dung de ky token va xac thuc token. Neu khoa bi lo, bat ky ai co khoa do deu co the tao token moi ma he thong se xem nhu hop le.

Cac cach khoa co the bi lo:

- Nguoi tan cong co quyen doc repository hoac file build da dong goi.
- Ma nguon bi day len GitHub, GitLab hoac he thong quan ly ma nguon noi bo.
- Ung dung bi reverse-engineering tu file `.jar`.
- Nhan vien noi bo hoac ben thu ba co quyen truy cap source code.
- Khoa qua ngan hoac de doan nen co the bi brute-force/dictionary attack.

Hau qua:

- Ke tan cong tao token voi `subject = "admin"` de mao danh quan tri vien.
- Ke tan cong gan subject cua bat ky nguoi dung nao de chiem phien dang nhap.
- Neu he thong chi dua vao JWT de phan quyen, ke tan cong co the truy cap API nhay cam, dat lenh giao dich, xem du lieu ca nhan hoac thay doi cau hinh he thong.
- Viec thu hoi token gia mao rat kho neu khong co blacklist, token version, rotation key hoac co che revoke rieng.

Giai phap dung la khong hardcode secret key trong ma nguon. Khoa nen duoc lay tu bien moi truong, secret manager, vault hoac he thong cau hinh bao mat. Voi yeu cau bai tap, bien moi truong `JWT_SECRET_KEY` la cach the hien phu hop. Khoa cung can dat toi thieu 32 byte khi dung HS256 de dam bao muc an toan 256 bit.

## 3. Lo hong 2: ACCESS_TOKEN_EXPIRATION_DAYS = 30

Code ban dau dat access token song 30 ngay:

```java
private static final long ACCESS_TOKEN_EXPIRATION_DAYS = 30;
```

Access token nen co vong doi ngan vi no thuong duoc gui kem moi request. Neu token bi danh cap qua XSS, log, may nguoi dung bi nhiem ma doc, proxy doc hai hoac luu tru sai cach, ke tan cong co the su dung token do cho den khi token het han.

Voi thoi gian song 30 ngay, "cua so khai thac" qua lon. Ke tan cong co nhieu thoi gian de:

- Goi API trai phep trong nhieu ngay.
- Thuc hien nhieu giao dich bat hop phap.
- Thu thap du lieu nguoi dung hoac du lieu tai chinh.
- Duy tri truy cap ngay ca khi mat khau nguoi dung da bi doi, neu he thong khong co co che revoke token.

Giai phap la giam thoi gian song access token xuong muc ngan, vi du 15 phut. Neu can trai nghiem dang nhap lau hon, he thong nen tach access token va refresh token. Access token ngan han dung de truy cap API, refresh token duoc bao ve chat che hon va dung de cap access token moi.

## 4. Kich ban tan cong cu the

Kich ban 1 - Secret key bi lo tu source code:

1. Ke tan cong doc duoc ma nguon va lay `HARDCODED_SECRET_KEY`.
2. Ke tan cong tao JWT moi voi `subject = "admin"`.
3. Token duoc ky bang dung secret key.
4. He thong goi `validateToken()` va chap nhan token.
5. Ke tan cong co quyen cua admin ma khong can biet mat khau admin.

Kich ban 2 - Token hop le bi danh cap:

1. Nguoi dung dang nhap va nhan access token.
2. Token bi lo qua may tinh nhiem ma doc, log request hoac kenh truyen khong an toan.
3. Vi token song 30 ngay, ke tan cong co the dung token trong thoi gian dai.
4. Neu he thong giao dich chung khoan, hau qua co the la dat lenh trai phep, xem thong tin tai khoan, thay doi thong tin nguoi dung hoac gay thiet hai tai chinh.

Kich ban 3 - Secret key yeu bi brute-force:

1. Ke tan cong co mot JWT hop le.
2. Ke tan cong thu nhieu secret key pho bien de tim khoa ky token.
3. Neu khoa ngan, de doan hoac nam trong dictionary, khoa co the bi tim ra.
4. Sau khi co khoa, ke tan cong co the tao token tuy y.

## 5. Huong khac phuc

Ban sua can dam bao:

- Khong con `HARDCODED_SECRET_KEY`.
- Secret key duoc lay tu `System.getenv("JWT_SECRET_KEY")`.
- Kiem tra secret key khong rong va co do dai toi thieu 32 byte.
- Doi `ACCESS_TOKEN_EXPIRATION_DAYS` thanh `ACCESS_TOKEN_EXPIRATION_MINUTES = 15`.
- Khi validate token that bai, he thong can ghi log canh bao.
- Token gia mao voi secret key sai phai bi tu choi.
- Token hop le phai co expiration cach issued time dung 15 phut va bi tu choi sau khi qua han.

Ket luan: hai van de trong code ban dau khong nam o viec dung JWT, ma nam o cach trien khai JWT. JWT chi an toan khi secret key duoc bao ve tot, du do manh, va access token co thoi gian song ngan.
