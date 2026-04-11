CREATE DATABASE IF NOT EXISTS company_db;
USE company_db;

CREATE TABLE IF NOT EXISTS employees (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    role VARCHAR(50) NOT NULL
);

INSERT INTO employees (username, role) VALUES 
('admin', 'admin'), ('jsmith', 'user'), ('ntran', 'user'), 
('mwilson', 'user'), ('dlee', 'manager'), ('root', 'admin');

CREATE TABLE IF NOT EXISTS confidential (
    id INT AUTO_INCREMENT PRIMARY KEY,
    title VARCHAR(100),
    classification VARCHAR(50)
);

INSERT INTO confidential (title, classification) VALUES 
('API Keys', 'TOP SECRET'), ('VPN Credentials', 'SECRET'), 
('Database Backup', 'SECRET'), ('SSH Keys Location', 'CONFIDENTIAL');