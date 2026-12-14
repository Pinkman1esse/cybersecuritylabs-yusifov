-- Схема і тестові дані «Деканату» (вразлива база vuln.db).
-- У safe.db ті самі дані, але в users.password - хеш PBKDF2-SHA256 із сіллю.
-- Усі люди вигадані. Сервер створює обидві бази сам при запуску.

BEGIN TRANSACTION;
CREATE TABLE feedback (id INTEGER PRIMARY KEY, text TEXT);
CREATE TABLE students (id INTEGER PRIMARY KEY, surname TEXT, name TEXT, group_name TEXT,
                                   email TEXT, phone TEXT, birth TEXT, avg_grade REAL, hidden INTEGER);
INSERT INTO "students" VALUES(1,'Бондаренко','Олена','6.04.122.010.23.1','o.bondarenko@student.example','+380 67 111 2201','2005-03-14',91.5,0);
INSERT INTO "students" VALUES(2,'Ковальчук','Андрій','6.04.122.010.23.1','a.kovalchuk@student.example','+380 50 111 2202','2005-07-02',78.0,0);
INSERT INTO "students" VALUES(3,'Мельник','Ірина','6.04.122.010.23.2','i.melnyk@student.example','+380 63 111 2203','2004-11-23',84.2,0);
INSERT INTO "students" VALUES(4,'Шевченко','Дмитро','6.04.122.010.23.2','d.shevchenko@student.example','+380 97 111 2204','2005-01-30',69.8,0);
INSERT INTO "students" VALUES(5,'Ткаченко','Марія','6.04.122.010.23.3','m.tkachenko@student.example','+380 66 111 2205','2005-09-09',95.1,0);
INSERT INTO "students" VALUES(6,'Кравець','Богдан','6.04.122.010.23.3','b.kravets@student.example','+380 68 111 2206','2004-12-12',73.4,0);
INSERT INTO "students" VALUES(7,'Олійник','Софія','6.04.122.010.23.3','s.oliinyk@student.example','+380 99 111 2207','2005-05-27',88.9,0);
INSERT INTO "students" VALUES(8,'Лисенко','Максим','6.04.122.010.23.1','m.lysenko@student.example','+380 73 111 2208','2005-02-18',81.0,0);
INSERT INTO "students" VALUES(9,'Руденко','Анна','6.04.122.010.23.2','a.rudenko@student.example','+380 95 111 2209','2004-10-05',90.3,0);
INSERT INTO "students" VALUES(10,'Савченко','Ігор','6.04.122.010.23.3','i.savchenko@student.example','+380 67 111 2210','2005-08-21',66.7,0);
INSERT INTO "students" VALUES(11,'Гончаренко','Віктор','6.04.122.010.23.2','v.honcharenko@student.example','+380 50 111 2211','2004-04-04',52.0,1);
INSERT INTO "students" VALUES(12,'Поліщук','Яна','6.04.122.010.23.1','y.polishchuk@student.example','+380 63 111 2212','2005-06-16',47.5,1);
CREATE TABLE users (id INTEGER PRIMARY KEY, login TEXT UNIQUE, password TEXT, role TEXT);
INSERT INTO "users" VALUES(1,'admin','Dekanat#2026','адміністратор');
INSERT INTO "users" VALUES(2,'metodyst','kafedra122','методист');
INSERT INTO "users" VALUES(3,'o.bondarenko','olena2005','студент');
INSERT INTO "users" VALUES(4,'m.tkachenko','qwerty123','студент');
COMMIT;
