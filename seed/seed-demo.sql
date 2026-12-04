-- Fictional demonstration records only. Never add production applicant data here.
INSERT INTO applications
    (application_no, applicant_name, mobile, dob, gender, marital_status,
     village, block, bank_account, ifsc, status, submitted_at, decided_at, decided_by)
VALUES
    ('DEMO-PENDING-001', 'Demo Applicant One', '9999999001', '1955-04-12',
     'Female', 'Widowed', 'Sample Village', 'Sonari', '000000000001', 'DEMO0000001',
     'PENDING', CURRENT_TIMESTAMP - INTERVAL '2 days', NULL, NULL),
    ('DEMO-APPROVED-001', 'Demo Applicant Two', '9999999002', '1950-09-03',
     'Male', 'Married', 'Example Hamlet', 'Rajapara', '000000000002', 'DEMO0000002',
     'APPROVED', CURRENT_TIMESTAMP - INTERVAL '20 days', CURRENT_TIMESTAMP - INTERVAL '18 days', 'demo-officer'),
    ('DEMO-REJECTED-001', 'Demo Applicant Three', '9999999003', '1948-02-20',
     'Female', 'Unmarried', 'Sample Village', 'Borgaon', '000000000003', 'DEMO0000003',
     'REJECTED', CURRENT_TIMESTAMP - INTERVAL '15 days', CURRENT_TIMESTAMP - INTERVAL '12 days', 'demo-officer'),
    ('DEMO-PENDING-002', 'Demo Applicant Four', '9999999004', '1952-07-18',
     'Male', 'Married', 'Example Hamlet', 'Namti', '000000000004', 'DEMO0000004',
     'PENDING', CURRENT_TIMESTAMP - INTERVAL '1 day', NULL, NULL);

INSERT INTO audit_log (application_id, action, actor, note, at)
SELECT id, status, 'demo-seed', 'Fictional demonstration record', COALESCE(decided_at, submitted_at)
FROM applications
WHERE application_no IN ('DEMO-APPROVED-001', 'DEMO-REJECTED-001');
