import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;

import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedList;
import java.util.Map;
import java.util.Queue;
import java.util.Scanner;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;

/**
 * CyberLog Analyzer
 *
 * A Java application that processes and analyzes security logs.
 *
 * Features include:
 * - File importing and validation
 * - Login activity analysis
 * - IP address tracking
 * - Username and IP searching
 * - Recursive failed-login analysis
 * - Report exporting
 *
 * @author Jaden King
 */
public class CyberLogAnalyzer
{
    // Stores every raw log line loaded from the selected file.
    private static ArrayList<String> logEntries;

    // Stores parsed and validated log entries.
    // Each String[] contains four fields:
    // Date, Username, IP Address, and Status.
    private static ArrayList<String[]> parsedLogEntries;

    // Displays analysis and search results inside the dashboard.
    private static JTextArea resultsArea;

    // Displays the current file-loading status.
    private static JLabel statusLabel;

    /**
     * Initializes the application's collections and GUI.
     */
    public static void main(String[] args)
    {
        // Create the ArrayLists before processing log files.
        logEntries = new ArrayList<>();
        parsedLogEntries = new ArrayList<>();

        // Build and display the application.
        javax.swing.SwingUtilities.invokeLater(() -> createGUI());
    }

    /**
     * Creates the CyberLog Analyzer dashboard.
     * Organizes file controls, search options, and results.
     */
    public static void createGUI()
    {
        // Create the main application window.
        JFrame frame = new JFrame("CyberLog Analyzer");

        // Create panels for the different dashboard sections.
        JPanel mainPanel = new JPanel(new BorderLayout(10, 10));
        JPanel headerPanel = new JPanel(new BorderLayout());
        JPanel controlPanel = new JPanel(new FlowLayout());
        JPanel searchPanel = new JPanel(new FlowLayout());
        JPanel topPanel = new JPanel(new BorderLayout());
        JPanel actionPanel = new JPanel(new BorderLayout());

        // Create the application title and description.
        JLabel titleLabel = new JLabel("CyberLog Analyzer");

        JLabel descriptionLabel =
            new JLabel("Security Log Analysis Dashboard");

        // Create file-management buttons.
        JButton loadButton = new JButton("Load Log File");
        JButton analyzeButton = new JButton("Analyze Logs");
        JButton exportButton = new JButton("Export Report");

        // Create search components.
        JLabel searchLabel = new JLabel("Search:");

        JTextField searchField = new JTextField(15);

        JComboBox<String> searchTypeCombo =
            new JComboBox<>(new String[] {"Username", "IP Address"});

        JCheckBox includeSuccessfulCheckBox =
            new JCheckBox("Include Successful Logins");

        JButton searchButton = new JButton("Search Logs");

        // Create the dashboard results area.
        resultsArea = new JTextArea();

        // Prevent users from editing displayed results.
        resultsArea.setEditable(false);

        // Use a monospaced font for readable log information.
        resultsArea.setFont(new Font("Monospaced", Font.PLAIN, 13));

        // Add scrolling for large amounts of log data.
        JScrollPane resultsScrollPane = new JScrollPane(resultsArea);

        // Create the status bar.
        statusLabel = new JLabel("Status: No log file loaded");

        // Improve the appearance of the headings.
        titleLabel.setFont(new Font("SansSerif", Font.BOLD, 24));

        descriptionLabel.setFont(
            new Font("SansSerif", Font.PLAIN, 14)
        );

        searchLabel.setFont(new Font("SansSerif", Font.BOLD, 14));

        // Add spacing around the dashboard.
        mainPanel.setBorder(
            BorderFactory.createEmptyBorder(15, 15, 15, 15)
        );

        // Add a title around the results section.
        resultsScrollPane.setBorder(
            BorderFactory.createTitledBorder("Analysis Results")
        );

        // Organize the header.
        headerPanel.add(titleLabel, BorderLayout.NORTH);
        headerPanel.add(descriptionLabel, BorderLayout.SOUTH);

        // Organize the file-management buttons.
        controlPanel.add(loadButton);
        controlPanel.add(analyzeButton);
        controlPanel.add(exportButton);

        // Organize the search controls.
        searchPanel.add(searchLabel);
        searchPanel.add(searchTypeCombo);
        searchPanel.add(searchField);
        searchPanel.add(includeSuccessfulCheckBox);
        searchPanel.add(searchButton);

        // Combine file controls and search controls.
        actionPanel.add(controlPanel, BorderLayout.NORTH);
        actionPanel.add(searchPanel, BorderLayout.SOUTH);

        // Build the upper dashboard section.
        topPanel.add(headerPanel, BorderLayout.NORTH);
        topPanel.add(actionPanel, BorderLayout.CENTER);

        // Add all dashboard sections to the main panel.
        mainPanel.add(topPanel, BorderLayout.NORTH);
        mainPanel.add(resultsScrollPane, BorderLayout.CENTER);
        mainPanel.add(statusLabel, BorderLayout.SOUTH);

        // Runs when the Load Log File button is clicked.
        loadButton.addActionListener(event ->
        {
            loadLogFile();
        });

        // Runs when the Analyze Logs button is clicked.
        analyzeButton.addActionListener(event ->
        {
            // Only analyze logs when valid entries exist.
            if (!parsedLogEntries.isEmpty())
            {
                // Clear previous results before displaying analysis.
                resultsArea.setText("");

                // Perform login analysis.
                analyzeLogEntries();

                // Perform IP address activity analysis.
                analyzeIPActivity();

                // Return the results display to the top.
                resultsArea.setCaretPosition(0);
            }
            else
            {
                JOptionPane.showMessageDialog(
                    frame,
                    "Please load a valid log file first."
                );
            }
        });

        // Runs when the Search Logs button is clicked.
        searchButton.addActionListener(event ->
        {
            // Search using the selected options.
            searchLogs(
                searchField.getText(),
                (String) searchTypeCombo.getSelectedItem(),
                includeSuccessfulCheckBox.isSelected()
            );
        });

        // Runs when the Export Report button is clicked.
        exportButton.addActionListener(event ->
        {
            exportReport();
        });

        // Add the completed dashboard to the application window.
        frame.add(mainPanel);

        // Configure the application window.
        frame.setSize(850, 550);
        frame.setMinimumSize(new Dimension(700, 450));
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setLocationRelativeTo(null);
        frame.setVisible(true);
    }

    /**
     * Validates the structure and contents of a security log entry.
     *
     * @param fields the fields extracted from a log entry
     * @return true if the entry is valid
     */
    public static boolean isValidLog(String[] fields)
    {
        // Rule 1: A log entry must contain exactly four fields.
        if (fields == null || fields.length != 4)
        {
            return false;
        }

        // Rule 2: No field can be empty.
        for (String field : fields)
        {
            if (field == null || field.trim().isEmpty())
            {
                return false;
            }
        }

        // Rule 3: The date must follow the required format.
        if (!isValidDate(fields[0].trim()))
        {
            return false;
        }

        // Rule 4: The IP address must be valid.
        if (!isValidIPAddress(fields[2].trim()))
        {
            return false;
        }

        // Rule 5: The status must be SUCCESS or FAILED.
        if (!(fields[3].trim().equalsIgnoreCase("SUCCESS") ||
              fields[3].trim().equalsIgnoreCase("FAILED")))
        {
            return false;
        }

        return true;
    }

    /**
     * Validates a date using Java's LocalDate class.
     *
     * @param date the date to validate
     * @return true if the date is valid
     */
    public static boolean isValidDate(String date)
    {
        try
        {
            // Create a strict date formatter.
            DateTimeFormatter formatter =
                DateTimeFormatter.ofPattern("uuuu-MM-dd")
                    .withResolverStyle(ResolverStyle.STRICT);

            // Attempt to convert the String into a valid date.
            LocalDate.parse(date, formatter);

            return true;
        }
        catch (DateTimeParseException e)
        {
            // Invalid dates are rejected.
            return false;
        }
    }

    /**
     * Validates an IPv4 address.
     *
     * @param ipAddress the address to validate
     * @return true if the IPv4 address is valid
     */
    public static boolean isValidIPAddress(String ipAddress)
    {
        // Split the address into its four sections.
        String[] octets = ipAddress.split("\\.", -1);

        // An IPv4 address must contain exactly four octets.
        if (octets.length != 4)
        {
            return false;
        }

        // Examine each octet.
        for (String octet : octets)
        {
            // Each octet must contain one to three digits.
            if (!octet.matches("[0-9]{1,3}"))
            {
                return false;
            }

            // Convert the octet into an integer.
            int value = Integer.parseInt(octet);

            // IPv4 octets must be between 0 and 255.
            if (value < 0 || value > 255)
            {
                return false;
            }
        }

        return true;
    }

    /**
     * Processes and validates every loaded log entry.
     */
    public static void processLogEntries()
    {
        int validEntries = 0;
        int invalidEntries = 0;

        // Remove previously processed records.
        parsedLogEntries.clear();

        // Examine every raw log entry.
        for (String line : logEntries)
        {
            // Split the log entry into four fields.
            // Example: 2025-11-01,jdoe,192.168.1.10,SUCCESS
            // -1 preserves empty trailing fields for validation.
            String[] fields = line.split(",", -1);

            // Store valid records for analysis.
            if (isValidLog(fields))
            {
                parsedLogEntries.add(fields);
                validEntries++;
            }
            else
            {
                // Count records that fail validation.
                invalidEntries++;
            }
        }

        // Display processing results inside the dashboard.
        resultsArea.setText(
            "LOG PROCESSING SUMMARY\n" +
            "------------------------------\n" +
            "Valid Entries: " + validEntries + "\n" +
            "Invalid Entries: " + invalidEntries + "\n\n"
        );
    }

    /**
     * Allows the user to select and load a security log file.
     * Handles file-reading errors and processes valid entries.
     */
    public static void loadLogFile()
    {
        // Create the file chooser.
        JFileChooser fileChooser = new JFileChooser();

        // Display the file selection window.
        int choice = fileChooser.showOpenDialog(null);

        // Stop if the user cancels.
        if (choice != JFileChooser.APPROVE_OPTION)
        {
            return;
        }

        // Store the selected file.
        File selectedFile = fileChooser.getSelectedFile();

        // Verify that the file can be read.
        if (!selectedFile.isFile() || !selectedFile.canRead())
        {
            JOptionPane.showMessageDialog(
                null,
                "The selected file cannot be read.",
                "File Error",
                JOptionPane.ERROR_MESSAGE
            );

            return;
        }

        // Temporarily store the newly loaded log entries.
        ArrayList<String> newLogEntries = new ArrayList<>();

        try (Scanner fileScanner = new Scanner(selectedFile))
        {
            // Read the file line by line.
            while (fileScanner.hasNextLine())
            {
                newLogEntries.add(fileScanner.nextLine());
            }

            // Detect underlying Scanner I/O errors before replacing data.
            if (fileScanner.ioException() != null)
            {
                throw fileScanner.ioException();
            }
        }
        catch (IOException | IllegalStateException e)
        {
            // Display an error if reading fails.
            JOptionPane.showMessageDialog(
                null,
                "Unable to read the selected file:\n" + e.getMessage(),
                "File Reading Error",
                JOptionPane.ERROR_MESSAGE
            );

            return;
        }

        // Replace old data only after reading succeeds.
        logEntries.clear();
        logEntries.addAll(newLogEntries);

        // Validate and process the loaded entries.
        processLogEntries();

        // Update the dashboard status bar.
        statusLabel.setText(
            "Status: Loaded " + logEntries.size() +
            " log entries from " + selectedFile.getName()
        );
    }

    /**
     * Analyzes successful and failed login attempts.
     * Uses recursion to calculate the longest failed-login streak.
     */
    public static void analyzeLogEntries()
    {
        int successfulLogins = 0;
        int failedLogins = 0;

        // Find the longest consecutive failed-login streak.
        int longestFailedStreak =
            findLongestFailedStreak(0, 0, 0);

        // Examine every validated log entry.
        for (String[] fields : parsedLogEntries)
        {
            // Count successful login attempts.
            if (fields[3].trim().equalsIgnoreCase("SUCCESS"))
            {
                successfulLogins++;
            }

            // Count failed login attempts.
            else if (fields[3].trim().equalsIgnoreCase("FAILED"))
            {
                failedLogins++;
            }
        }

        // Display login analysis inside the dashboard.
        resultsArea.append(
            "LOGIN ANALYSIS\n" +
            "------------------------------\n" +
            "Successful Logins: " + successfulLogins + "\n" +
            "Failed Logins: " + failedLogins + "\n" +
            "Longest Failed Login Streak: " +
            longestFailedStreak + "\n\n"
        );
    }

    /**
     * Analyzes IP address activity using a HashMap and HashSet.
     */
    public static void analyzeIPActivity()
    {
        // Store IP addresses and their occurrence counts.
        HashMap<String, Integer> ipActivityMap = new HashMap<>();

        // Store unique IP addresses without duplicates.
        HashSet<String> uniqueIPAddresses = new HashSet<>();

        // Examine each validated log entry.
        for (String[] fields : parsedLogEntries)
        {
            // Extract the IP address from the third field.
            String ipAddress = fields[2].trim();

            // Add the IP address to the HashSet.
            // Duplicate addresses are automatically ignored.
            uniqueIPAddresses.add(ipAddress);

            // Check whether the IP address already exists.
            if (ipActivityMap.containsKey(ipAddress))
            {
                // Increase the existing occurrence count.
                ipActivityMap.put(
                    ipAddress,
                    ipActivityMap.get(ipAddress) + 1
                );
            }
            else
            {
                // Add a new IP address with an initial count of one.
                ipActivityMap.put(ipAddress, 1);
            }
        }

        // Prepare the IP analysis results.
        String results = "IP ADDRESS ACTIVITY\n";
        results += "------------------------------\n";

        // Display the total number of unique addresses.
        results += "Unique IP Addresses: " +
            uniqueIPAddresses.size() + "\n\n";

        // Create an iterator for the HashMap.
        Iterator<Map.Entry<String, Integer>> mapIterator =
            ipActivityMap.entrySet().iterator();

        // Examine each key-value pair.
        while (mapIterator.hasNext())
        {
            Map.Entry<String, Integer> mapEntry =
                mapIterator.next();

            // Add the IP address and its count to the results.
            results += mapEntry.getKey() + " : " +
                mapEntry.getValue() + " entries\n";
        }

        // Display IP activity below the login analysis.
        resultsArea.append(results + "\n");
    }

    /**
     * Recursively finds the longest consecutive failed-login streak.
     *
     * @param index the current log entry index
     * @param currentStreak the current number of consecutive failures
     * @param longestStreak the longest streak found so far
     * @return the longest consecutive failed-login streak
     */
    public static int findLongestFailedStreak(
        int index,
        int currentStreak,
        int longestStreak)
    {
        // Base case: Stop when all entries have been examined.
        if (index >= parsedLogEntries.size())
        {
            return longestStreak;
        }

        // Retrieve the current log entry.
        String[] fields = parsedLogEntries.get(index);

        // Check whether the current login attempt failed.
        if (fields[3].trim().equalsIgnoreCase("FAILED"))
        {
            // Increase the current consecutive-failure count.
            currentStreak++;

            // Update the longest streak when necessary.
            if (currentStreak > longestStreak)
            {
                longestStreak = currentStreak;
            }
        }
        else
        {
            // A successful login resets the current streak.
            currentStreak = 0;
        }

        // Recursively examine the next log entry.
        return findLongestFailedStreak(
            index + 1,
            currentStreak,
            longestStreak
        );
    }

    /**
     * Searches processed log entries using the selected options.
     *
     * @param searchTerm the username or IP address to search
     * @param searchType the selected search category
     * @param includeSuccessful whether successful logins are included
     */
    public static void searchLogs(
        String searchTerm,
        String searchType,
        boolean includeSuccessful)
    {
        // Verify that valid log entries are available.
        if (parsedLogEntries.isEmpty())
        {
            JOptionPane.showMessageDialog(
                null,
                "Please load a valid log file before searching."
            );

            return;
        }

        // Prepare the search term.
        String searchValue = searchTerm.trim().toLowerCase();

        // Make sure the user entered a search term.
        if (searchValue.isEmpty())
        {
            JOptionPane.showMessageDialog(
                null,
                "Please enter a username or IP address."
            );

            return;
        }

        // Create a Queue to store matching search results.
        Queue<String> searchResultsQueue = new LinkedList<>();

        // Examine every processed log entry.
        for (String[] fields : parsedLogEntries)
        {
            String currentValue;

            // Determine which field should be searched.
            if (searchType.equals("Username"))
            {
                currentValue = fields[1].trim().toLowerCase();
            }
            else
            {
                currentValue = fields[2].trim().toLowerCase();
            }

            // Check whether the selected field contains the search term.
            boolean matches = currentValue.contains(searchValue);

            // Exclude successful logins when the checkbox is unchecked.
            if (!includeSuccessful &&
                fields[3].trim().equalsIgnoreCase("SUCCESS"))
            {
                matches = false;
            }

            // Add matching entries to the Queue.
            if (matches)
            {
                searchResultsQueue.add(
                    "Date: " + fields[0] +
                    "\nUsername: " + fields[1] +
                    "\nIP Address: " + fields[2] +
                    "\nStatus: " + fields[3] + "\n\n"
                );
            }
        }

        // Retrieve matching records in FIFO order.
        String results = "";

        while (!searchResultsQueue.isEmpty())
        {
            results += searchResultsQueue.remove();
        }

        // Display search results inside the dashboard.
        if (results.isEmpty())
        {
            resultsArea.setText(
                "No matching log entries were found."
            );
        }
        else
        {
            resultsArea.setText(
                "SEARCH RESULTS\n" +
                "------------------------------\n\n" +
                results
            );
        }

        // Return the results display to the top.
        resultsArea.setCaretPosition(0);
    }

    /**
     * Exports processed security log entries into a text report.
     * Handles file-writing errors and prevents accidental overwriting.
     */
    public static void exportReport()
    {
        // Check whether valid log entries are available.
        if (parsedLogEntries.isEmpty())
        {
            JOptionPane.showMessageDialog(
                null,
                "Please load a valid log file before exporting."
            );

            return;
        }

        // Create the file chooser.
        JFileChooser fileChooser = new JFileChooser();

        // Display the save dialog.
        int choice = fileChooser.showSaveDialog(null);

        // Stop if the user cancels.
        if (choice != JFileChooser.APPROVE_OPTION)
        {
            return;
        }

        // Store the selected output file.
        File selectedFile = fileChooser.getSelectedFile();

        // Ask for confirmation before overwriting an existing file.
        if (selectedFile.exists())
        {
            int overwriteChoice = JOptionPane.showConfirmDialog(
                null,
                "This file already exists. Do you want to overwrite it?",
                "Confirm Overwrite",
                JOptionPane.YES_NO_OPTION
            );

            if (overwriteChoice != JOptionPane.YES_OPTION)
            {
                return;
            }
        }

        // Open the report file for writing.
        try (PrintWriter reportWriter =
                 new PrintWriter(new FileWriter(selectedFile)))
        {
            // Write the report heading.
            reportWriter.println("CyberLog Analyzer Report");
            reportWriter.println("=========================");
            reportWriter.println();

            // Write the total number of valid entries.
            reportWriter.println(
                "Total Valid Entries: " + parsedLogEntries.size()
            );

            reportWriter.println();

            // Export every validated log entry.
            for (String[] fields : parsedLogEntries)
            {
                reportWriter.println("Date: " + fields[0]);
                reportWriter.println("Username: " + fields[1]);
                reportWriter.println("IP Address: " + fields[2]);
                reportWriter.println("Status: " + fields[3]);
                reportWriter.println();
            }

            // Check whether a writing error occurred.
            if (reportWriter.checkError())
            {
                throw new IOException(
                    "An error occurred while writing the report."
                );
            }
        }
        catch (IOException e)
        {
            // Display an error if the report cannot be saved.
            JOptionPane.showMessageDialog(
                null,
                "Unable to save the report:\n" + e.getMessage(),
                "Export Error",
                JOptionPane.ERROR_MESSAGE
            );

            return;
        }

        // Confirm success only after the report writer closes.
        JOptionPane.showMessageDialog(
            null,
            "Report successfully exported!"
        );
    }
}