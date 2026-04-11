-- ============================================================
-- ABC Corporation Mock Database
-- Purpose: SQLmap demo target + MySQL brute force practice
-- ============================================================

USE company_db;

-- ============================================================
-- TABLE 1: employees (SQLi target chính)
-- ============================================================
CREATE TABLE IF NOT EXISTS employees (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    username    VARCHAR(50) NOT NULL UNIQUE,
    password    VARCHAR(255) NOT NULL,
    email       VARCHAR(100),
    full_name   VARCHAR(100),
    department  VARCHAR(50),
    role        VARCHAR(30),
    salary      INT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO employees (username, password, email, full_name, department, role, salary) VALUES
('admin',    MD5('admin123'),    'admin@abc-corp.local',   'System Administrator', 'IT',       'admin',   85000),
('jsmith',   MD5('john2026'),    'j.smith@abc-corp.local', 'John Smith',           'Finance',  'user',    62000),
('ntran',    MD5('nguyen@123'),  'n.tran@abc-corp.local',  'Nguyen Tran',          'HR',       'user',    58000),
('mwilson',  MD5('mike#2026'),   'm.wilson@abc-corp.local','Mike Wilson',          'Sales',    'user',    67000),
('dlee',     MD5('dlee_mgr!'),   'd.lee@abc-corp.local',   'Diana Lee',            'IT',       'manager', 92000),
('sgarcia',  MD5('pass1234'),    's.garcia@abc-corp.local','Sofia Garcia',         'Finance',  'user',    61000),
('backup',   MD5('backup_svc'),  'backup@abc-corp.local',  'Backup Service',       'IT',       'service', 0),
('root',     MD5('toor'),        'root@abc-corp.local',    'Root Account',         'IT',       'admin',   0);

-- ============================================================
-- TABLE 2: confidential (sensitive data để demo data leak)
-- ============================================================
CREATE TABLE IF NOT EXISTS confidential (
    id             INT AUTO_INCREMENT PRIMARY KEY,
    title          VARCHAR(100),
    content        TEXT,
    classification VARCHAR(30),
    owner          VARCHAR(50),
    created_at     DATETIME DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO confidential (title, content, classification, owner) VALUES
('API Keys',
 'AWS_ACCESS_KEY=AKIA4XFAKE2026DEMO\nAWS_SECRET=wJalrXUtnFEMI/K7MDENG/FAKEDEMOKEY\nStripe_API=sk_test_FAKE_DEMO_KEY_2026',
 'TOP SECRET', 'admin'),

('VPN Credentials',
 'VPN Server: vpn.abc-corp.local\nUsername: vpnadmin\nPassword: VpnP@ss2026!\nProtocol: OpenVPN',
 'SECRET', 'dlee'),

('Database Backup Location',
 'Primary: \\\\FILESERVER01\\backups\\db\nSecondary: s3://abc-corp-backup/db/\nEncryption Key: AES256-FAKE-KEY-DEMO',
 'SECRET', 'backup'),

('SSH Keys Location',
 'Production keys: /root/.ssh/id_rsa\nBackup keys: /var/backup/ssh/\nPassphrase hint: company name + year',
 'CONFIDENTIAL', 'admin');

-- ============================================================
-- TABLE 3: access_log (để xem lateral movement sau SQLi)
-- ============================================================
CREATE TABLE IF NOT EXISTS access_log (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    username   VARCHAR(50),
    action     VARCHAR(100),
    ip_address VARCHAR(45),
    status     VARCHAR(20),
    timestamp  DATETIME DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO access_log (username, action, ip_address, status) VALUES
('admin',   'LOGIN',           '192.168.1.100', 'SUCCESS'),
('jsmith',  'LOGIN',           '192.168.1.105', 'SUCCESS'),
('unknown', 'LOGIN_ATTEMPT',   '10.10.10.55',   'FAILED'),
('unknown', 'LOGIN_ATTEMPT',   '10.10.10.55',   'FAILED'),
('unknown', 'LOGIN_ATTEMPT',   '10.10.10.55',   'FAILED'),
('admin',   'EXPORT_REPORT',   '192.168.1.100', 'SUCCESS'),
('dlee',    'ACCESS_PAYROLL',  '192.168.1.112', 'SUCCESS'),
('backup',  'DB_BACKUP',       '127.0.0.1',     'SUCCESS');

-- Xác nhận
SELECT 'employees' AS tbl, COUNT(*) AS rows FROM employees
UNION ALL
SELECT 'confidential', COUNT(*) FROM confidential
UNION ALL
SELECT 'access_log', COUNT(*) FROM access_log;
