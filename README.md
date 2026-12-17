# CyberLog Analyzer

A Java-based cybersecurity log analysis dashboard developed by Jaden King.

## Overview

CyberLog Analyzer is a desktop application designed to process, validate, and analyze security authentication logs.

Originally developed as a Java course project at Towson University, the application has been further improved as a personal cybersecurity programming project.

## Features

- Import security log files
- Validate dates, IP addresses, and login statuses
- Analyze successful and failed login attempts
- Identify consecutive failed-login streaks using recursion
- Track IP address activity using HashMap and HashSet
- Search records by username or IP address
- Export validated log entries into text reports
- Handle file errors using exception handling
- Display analysis results in a Java dashboard

## Technologies Used

- Java
- Java Swing
- Java Collections Framework
- File I/O
- Exception Handling
- Recursion
- Visual Studio Code

## Dashboard Preview

![CyberLog Analyzer Dashboard](screenshots/dashboard.png)

## Sample Log Format

The application accepts comma-separated authentication logs.

Example:

```text
2025-11-01,jdoe,192.168.1.10,SUCCESS
2025-11-02,asmith,10.0.0.5,FAILED
```

The application validates each entry before including it in analysis.

## How to Run

1. Download the repository.
2. Open the project folder in Visual Studio Code.
3. Open `src/CyberLogAnalyzer.java`.
4. Run the Java application.
5. Click **Load Log File**.
6. Select `sample-logs/test_security_logs.txt`.
7. Use the dashboard to analyze, search, and export results.

## Future Improvements

- Suspicious login activity detection
- Additional security log formats
- Advanced search filters
- CSV report exporting
- Expanded cybersecurity analytics

## Author

**Jaden King**

Information Technology Student  
Network Security Track  
Towson University
