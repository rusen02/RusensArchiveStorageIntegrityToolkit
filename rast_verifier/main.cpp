#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

// Cryptography and Torrent libraries
#include <botan/hash.h>
#include <botan/hex.h>
#include <libtorrent/add_torrent_params.hpp>
#include <libtorrent/alert_types.hpp>
#include <libtorrent/file_storage.hpp>
#include <libtorrent/session.hpp>
#include <libtorrent/torrent_handle.hpp>
#include <libtorrent/torrent_info.hpp>

// Linux (System Botan):
//  g++ -std=c++20 -O3 -flto main.cpp -o folder_checker -march=native $(pkg-config --cflags --libs botan-3 libtorrent-rasterbar)


// Windows (MinGW Cross-Compile):
// x86_64-w64-mingw32-g++ -std=c++20 -O3 -flto main.cpp -o folder_checker_win.exe -I"../botan_bld_win/include/botan-3" "../botan_bld_win/lib/libbotan-3.a" -static -lws2_32 -lcrypt32 -lbcrypt

// Global variables - constants
constexpr size_t BUFFER_SIZE = 256 * 1024; // 256 KiB
const std::string_view PROGRAM_NAME = "rast_verifier";
const std::string_view VERSION      = "0.8";
const std::string_view AUTHOR       = "rusen02";
const std::string_view YEAR         = "2026";

enum class OutputMode { Normal, Verbose, Quiet };

// Handles formatted terminal outputs and progress bar variants
class TerminalOutput {
public:
    OutputMode mode = OutputMode::Normal;
    std::string currentPrefix;

    void clearLine() const {
        if (mode != OutputMode::Quiet) {
            // Replaced string allocation with static string literal to avoid heap allocation overhead
            std::cout << "\r                                                                                                    \r" << std::flush;
        }
    }

    void printError(std::string_view text) const {
        if (mode != OutputMode::Quiet) {
            clearLine();
            std::cerr << text << "\n";
        }
    }

    void printVerbose(std::string_view text) const {
        if (mode == OutputMode::Verbose) {
            clearLine();
            std::cout << text << "\n";
        }
    }

    void printProgress(int percent) const {
        if (mode == OutputMode::Quiet) {
            return;
        }

        percent = std::clamp(percent, 0, 100);
        const int width = (mode == OutputMode::Verbose) ? 20 : 10;
        const int equal_char = (percent * width) / 100;

        // Directly stream output to avoid std::string dynamic heap allocations in hot loops
        std::cout << "\r" << currentPrefix << " %" << percent << " [";
        for (int i = 0; i < equal_char; ++i) { std::cout << '='; }
        if (percent < 100) {
            std::cout << '>';
            for (int i = equal_char + 1; i < width; ++i) { std::cout << '.'; }
        }
        std::cout << "]" << std::flush;
    }

    void finalizeProgress(bool success) const {
        if (mode == OutputMode::Quiet) {
            return;
        }
        printProgress(100);
        if (mode == OutputMode::Normal) {
            std::cout << (success ? " OK\n" : " Fail\n");
        } else {
            std::cout << "\n"; // Verbose mode leaves line and continues with summary
        }
    }
};
void printVersion() {
    std::cout << PROGRAM_NAME << " " << VERSION
              << " by " << AUTHOR << " at " << YEAR << "\n"
              << "Create or verify checksums using multiple hash algorithms "
              << "and verify torrent files.\n";
}

void printHelp() {
    printVersion();
    std::cout << "\n"
        << "Usage: " << PROGRAM_NAME << " [options]\n\n"
        << "Options:\n"
        << "  -h,   --help            Display this help message.\n"
        << "  -V,   --version         Display version information.\n"
        << "\n"
        << "Output Modes:\n"
        << "        (default)         Normal mode: Single line progress bar.\n"
        << "  -v,   --verbose         Verbose mode: Detailed output and large progress bar.\n"
        << "  -q,   --quiet           Quiet mode: Empty output, only 'OK'/'Fail' at the end.\n"
        << "\n"
        << "Target Selection (Only directories are accepted):\n"
        << "  -p <dir>, --path=<dir>  Specify the target directory.\n"
        << "  -w,   --write           Generate and save hash files (default is verify mode).\n"
        << "\n"
        << "Verification algorithms:\n"
        << "  -m,   --md5             Use MD5\n"
        << "  -s1,  --sha1            Use SHA-1\n"
        << "  -s2,  --sha256          Use SHA-256\n"
        << "  -s5,  --sha512          Use SHA-512\n"
        << "  -b2,  --blake2          Use BLAKE2b-512\n"
        << "  -t,   --torrent         Verify via .torrent file\n";
}


// Struct to map absolute paths to relative paths for reporting
struct FileNode {
    std::string fullPath;       // Absolute path to the file
    std::string relativePath;   // Path relative to the root directory
};

// Helper to remove leading and trailing whitespace from strings
auto trim = [](const std::string& str) -> std::string {
    size_t first = str.find_first_not_of(" \t\n\r\f\v");
    size_t last  = str.find_last_not_of(" \t\n\r\f\v");
    // Return empty string if no non-whitespace characters found, otherwise return trimmed substring
    return (first == std::string::npos) ? "" : str.substr(first, last - first + 1);
};

// Custom comparator to sort files: Root directory files first, then subfolders alphabetically
bool compareFileNodes(const FileNode& a, const FileNode& b) {
    std::string_view pathA = a.relativePath;
    std::string_view pathB = b.relativePath;
    std::string_view parentA, parentB, fileA, fileB;
    size_t posA = pathA.find_last_of('/');
    size_t posB = pathB.find_last_of('/');

    // Extract parent directory paths
    if (posA == std::string_view::npos) { parentA = std::string_view(); } // File is in root directory
    else { parentA = pathA.substr(0, posA); } // File is in a subdirectory

    if (posB == std::string_view::npos) { parentB = std::string_view(); }
    else { parentB = pathB.substr(0, posB); }

    // Sort by filename if in the same directory
    if (parentA == parentB) {
        if (posA == std::string_view::npos) { fileA = pathA; } // Entire path is the filename
        else { fileA = pathA.substr(posA + 1); } // Extract filename after the last slash

        if (posB == std::string_view::npos) { fileB = pathB; }
        else { fileB = pathB.substr(posB + 1); }

        return fileA < fileB;
    }

    // Otherwise, sort by directory hierarchy
    return parentA < parentB;
}

// Recursively scans a directory, filters out hash/torrent/par2 files, and returns a sorted list of files.
std::vector<FileNode> getSortedFiles(const std::filesystem::path& dirPath) {
    std::vector<FileNode> allFiles;
    allFiles.reserve(1024); // Pre-allocate to reduce memory reallocations
    constexpr auto options = std::filesystem::directory_options::skip_permission_denied;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(dirPath, options)) {
        if (!entry.is_regular_file()) continue;
        const auto& path = entry.path();
        std::string ext = path.extension().string();
        // Convert extension to lowercase safely for comparison
        std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c){ return std::tolower(c); });
        // Exclude specific extensions
        if (ext == ".torrent" || ext == ".par2" || ext == ".md5" ||
            ext == ".sha1" || ext == ".sha256"  || ext == ".sha512" ||
            ext == ".blake2b") {
            continue;
        }
        allFiles.emplace_back(FileNode{path.string(), path.lexically_relative(dirPath).generic_string()});
    }
    // Sort the collected files
    std::sort(allFiles.begin(), allFiles.end(), compareFileNodes);
    return allFiles;
}

// *** Botan hash calculation function
int hashBotan(std::string_view folderPath, bool doWrite, std::string_view hashMode, TerminalOutput& term) {
    // Validate path and resolve absolute directory
    std::filesystem::path targetDir = std::filesystem::absolute(folderPath);

    if (!std::filesystem::exists(targetDir) || !std::filesystem::is_directory(targetDir)) {
        term.printError("Error: The specified path is not a valid folder or does not exist.");
        return 1;
    }

    // Local variables
    std::string folderName = targetDir.filename().string();
    std::string algoName, extension;
    std::vector<FileNode> allFiles = getSortedFiles(targetDir);
    uintmax_t correctCount = 0, incorrectCount = 0, totalSize = 0, bytesProcessed = 0;

    // Calculate TOTAL_SIZE for accurate percentage
    for (const auto& file : allFiles) {
        std::error_code ec;
        totalSize += std::filesystem::file_size(file.fullPath, ec);
    }

    // Hash mode type selection declaration
    if      (hashMode == "md5")    { algoName = "MD5";          extension = ".md5";     }
    else if (hashMode == "sha1")   { algoName = "SHA-1";        extension = ".sha1";    }
    else if (hashMode == "sha256") { algoName = "SHA-256";      extension = ".sha256";  }
    else if (hashMode == "sha512") { algoName = "SHA-512";      extension = ".sha512";  }
    else if (hashMode == "blake2") { algoName = "BLAKE2b(512)"; extension = ".blake2b"; }

    // Construct the output file path for the hash results
    std::string hashFilePath = (targetDir / (folderName + extension)).string();

    // Initialize the specific hash algorithm using Botan
    std::unique_ptr<Botan::HashFunction> hashObj = Botan::HashFunction::create(algoName);
    if (!hashObj) {
        term.printError("Error: Botan algorithm '" + algoName + "' is not available.");
        return 1;
    }

    // Set the prefix message based on whether user generating or verifying the files
    if (doWrite) {
        term.currentPrefix = ("Generating ") + algoName;
        term.printVerbose("\n--- Generating " + algoName + " File --- \n");
    }
    else {
        term.currentPrefix = ("Verifying ") + algoName;
        term.printVerbose("\n--- " + algoName + " File Integrity Check ---\n");
    }

    // Single global timer for the hashing stage to avoid unthrottled UI spamming across files
    auto last_update = std::chrono::steady_clock::now();

    auto calculateFileHash = [&](std::string_view path) -> std::string {
        std::ifstream file(std::string(path), std::ios::binary);
        if (!file.is_open()) return "";
        // Read file in chunks to maintain low memory overhead
        char buf[BUFFER_SIZE];
        hashObj->clear(); // Clear state in case of reuse
        while (file.read(buf, sizeof(buf)) || file.gcount() > 0) {
            std::streamsize bytesRead = file.gcount();
            hashObj->update(reinterpret_cast<const uint8_t*>(buf), bytesRead);
            bytesProcessed += bytesRead;

            if (totalSize > 0) {
                auto now = std::chrono::steady_clock::now();
                // Rate limit to max 4 refreshes per second
                if (std::chrono::duration_cast<std::chrono::milliseconds>(now - last_update).count() >= 250) {
                    int percent = static_cast<int>((bytesProcessed * 100.0) / totalSize);
                    term.printProgress(percent);
                    last_update = now;
                }
            }
        }
        // Return the final hash as a lowercase hexadecimal string
        return Botan::hex_encode(hashObj->final(), false);
    };

    // Execution Logic (Generate or Verify hashes)
    if (doWrite) {
        // GENERATION MODE: Calculate and save hashes to file
        std::ofstream outFile(hashFilePath);
        if (!outFile.is_open()) {
            term.printError("Error: Could not create hash file at " + hashFilePath + "\n");
            return 1;
        }
        for (const auto& file : allFiles) {
            std::string actualHash = calculateFileHash(file.fullPath);
            if (actualHash.empty()) {
                term.printVerbose("FAILED [Unreadable] " + file.relativePath);
                ++incorrectCount;
            }
            else {
                // Save hash in standard format: [HASH] *[RELATIVE_PATH]
                outFile << actualHash << " *" << file.relativePath << "\n";
                ++correctCount;
            }
        }
        outFile.close();

        term.finalizeProgress(incorrectCount == 0);
        term.printVerbose("\n--- Summary ---\nHash type : " + algoName + "\nFile count: " + std::to_string(correctCount) + "\nSaved to  : " + hashFilePath + "\n------------------------------\n");
    }
    else {
        // VERIFICATION MODE: Compare existing hashes against current files
        std::ifstream hashFile(hashFilePath);
        if (!hashFile.is_open()) {
            term.printError("Error: Could not open hash file. Are you sure you generated one?\n");
            return 1;
        }
        std::string line, expectedHash, filePart;
        std::istringstream iss;

        // Process each line in the hash file
        while (std::getline(hashFile, line)) {
            line = trim(line);
            // Skip empty lines or comments
            if (line.empty() || line.starts_with('#')) continue;

            iss.str(line);
            iss.clear();
            expectedHash.clear();
            filePart.clear();
            char asterisk;

            // Parse standard format: [HASH] *[RELATIVE_PATH]
            if (!(iss >> expectedHash >> asterisk) || asterisk != '*' || !std::getline(iss, filePart)) {
                term.printVerbose("FAILED [Invalid line format]  " + line);
                ++incorrectCount;
                continue;
            }

            std::string relativePath = trim(filePart);
            std::string fullFilePath = (targetDir / relativePath).string();

            // Calculate current hash and compare with the stored value
            std::string actualHash = calculateFileHash(fullFilePath);
            if (actualHash == expectedHash) {
                ++correctCount;
            }
            else if (actualHash.empty()) {
                term.printVerbose("FAILED [Unreadable]  " + relativePath);
                ++incorrectCount;
            }
            else if (actualHash != expectedHash){
                term.printVerbose("FAILED [Mismatch]  " + relativePath + "\nExpected: " + expectedHash + "\nActual  : " + actualHash);
                ++incorrectCount;
            }
        }
        hashFile.close();
        // Output final integrity results

        term.finalizeProgress(incorrectCount == 0);
        term.printVerbose("\n--- Summary ---\nValid hashes  : " + std::to_string(correctCount) + "\nInvalid hashes: " + std::to_string(incorrectCount) + "\nHash file     : " + hashFilePath + "\n------------------------------\n");
    }
    // Return 1 if there were any unreadable or mismatched files, otherwise 0
    return (incorrectCount > 0) ? 1 : 0;
}

// *** Torrent verification function
int torrentCalc(std::string_view folderPath, TerminalOutput& term) {
    // Validate path and resolve absolute directory
    std::filesystem::path targetDir = std::filesystem::absolute(folderPath);
    if (!std::filesystem::exists(targetDir) || !std::filesystem::is_directory(targetDir)) {
        term.printError("Error: The specified path is not a valid folder or does not exist.");
        return 1;
    }

    // Local variables
    std::string folderName = targetDir.filename().string();
    std::filesystem::path torrentFilePath = targetDir / (folderName + ".torrent");
    std::filesystem::path savePath;
    bool done = false, hadError = false;
    int failedPiecesCount = 0;

    if (!std::filesystem::exists(torrentFilePath)) {
        term.printError("Error: Torrent file not found: " + torrentFilePath.filename().string());
        return 1;
    }

    // Parse the local .torrent file
    libtorrent::error_code ec;
    auto torrentInfo = std::make_shared<libtorrent::torrent_info>(torrentFilePath.string(), ec);
    if (ec) {
        term.printError("Error: Could not parse torrent file: " + ec.message());
        return 1;
    }

    // Libtorrent appends the torrent's internal name to the save path automatically.
    // If the internal name matches to target folder, set the save path to the parent directory to prevent nested folders.
    if (torrentInfo->name() == folderName) {
        savePath = targetDir.parent_path();
    }
    else {
        savePath = targetDir;
    }

    term.currentPrefix = "Verifying Torrent";
    term.printVerbose("\n--- BitTorrent File Integrity Check ---\n");

    // Create a session with all network features disabled.
    libtorrent::settings_pack settings;
    // Only subscribe to status and error alerts; ignore network chatter
    settings.set_int(libtorrent::settings_pack::alert_mask, libtorrent::alert_category::status | libtorrent::alert_category::error);
    // Disable all P2P protocols to ensure local-only disk verification
    settings.set_bool(libtorrent::settings_pack::enable_dht, false);
    settings.set_bool(libtorrent::settings_pack::enable_lsd, false);
    settings.set_bool(libtorrent::settings_pack::enable_natpmp, false);
    settings.set_bool(libtorrent::settings_pack::enable_upnp, false);
    settings.set_str(libtorrent::settings_pack::listen_interfaces, "127.0.0.1:0");
    // Start session with settings
    libtorrent::session session(settings);

    // Add the torrent in paused+upload_mode:
    libtorrent::add_torrent_params params;
    params.ti        = torrentInfo;
    params.save_path = savePath.string();
    params.flags    |= libtorrent::torrent_flags::upload_mode;
    params.flags    &= ~libtorrent::torrent_flags::auto_managed;
    params.flags    |= libtorrent::torrent_flags::paused;

    libtorrent::torrent_handle handle = session.add_torrent(std::move(params));

    // Force disk I/O to re-evaluate pieces from disk instead of cache, then start checker
    handle.force_recheck();
    handle.resume();

    // Timer added specifically to throttle UI and libtorrent handle blocking
    auto last_update = std::chrono::steady_clock::now();

    while (!done) {
        session.wait_for_alert(std::chrono::milliseconds(250));
        std::vector<libtorrent::alert*> alerts;
        session.pop_alerts(&alerts);
        for (libtorrent::alert* alert : alerts) {
            if (libtorrent::alert_cast<libtorrent::torrent_checked_alert>(alert)) {
                done = true;
            }
            else if (auto* errAlert = libtorrent::alert_cast<libtorrent::torrent_error_alert>(alert)) {
                term.printError("Error: " + errAlert->error.message());
                hadError = true;
                done = true;
            }
        }
        // Print progress
        if (!done) {
            auto now = std::chrono::steady_clock::now();
            // Rate limit to max 4 refreshes per second to prevent mutex starvation
            if (std::chrono::duration_cast<std::chrono::milliseconds>(now - last_update).count() >= 250) {
                int progressPercent = static_cast<int>(handle.status().progress * 100.0f);
                term.printProgress(progressPercent);
                last_update = now;
            }
        }
    }

    if (hadError) {
        session.remove_torrent(handle);
        return 1;
    }

    // Query the per-piece verification results. true = OK, false = corrupt/missing.
    libtorrent::torrent_status status = handle.status(libtorrent::torrent_handle::query_pieces);
    const libtorrent::file_storage& fileStorage = torrentInfo->files();
    const int totalPieces = torrentInfo->num_pieces();
    const std::string folderPrefix = folderName + "/";
    std::set<std::string> corruptedFiles;

    for (int i = 0; i < totalPieces; ++i) {
        libtorrent::piece_index_t pieceIndex{i};
        // Skip successful pieces
        if (status.pieces[pieceIndex]) {
            continue;
        }

        ++failedPiecesCount;

        // Map this piece to the file(s) it overlaps, skipping libtorrent
        // internal padding files (used to align pieces to file boundaries).
        std::vector<std::string> currentPieceFiles;


        // Find which files overlap with this corrupted piece
        for (const libtorrent::file_slice& slice : fileStorage.map_block(pieceIndex, 0, torrentInfo->piece_size(pieceIndex))) {
            if (fileStorage.file_flags(slice.file_index) & libtorrent::file_storage::flag_pad_file)
                { continue;}

            std::string filePath = fileStorage.file_path(slice.file_index);
            // Remove the top-level directory prefix when present so the path
            // shown is relative to the selected folder, matching the hash output.
            // Format path cleanly

            if (filePath.starts_with(folderPrefix))
                { filePath = filePath.substr(folderPrefix.size()); }
            corruptedFiles.insert(filePath);
            currentPieceFiles.push_back(std::move(filePath));
        }

        // Print one line per failed piece, listing every file it touches
        std::string failedLine = "FAILED [Piece " + std::to_string(i) + "]  ";
        for (size_t j = 0; j < currentPieceFiles.size(); ++j) {
            if (j > 0) failedLine += ", ";
            failedLine += currentPieceFiles[j];
        }
        term.printVerbose(failedLine);
    }

    // Clean up
    session.remove_torrent(handle);
    term.finalizeProgress(failedPiecesCount == 0);

    std::string summary = "\n--- Summary ---\nTorrent file  : " + torrentFilePath.filename().string() +
                          "\nPiece size    : " + std::to_string(torrentInfo->piece_length() / 1024) + " KiB\n" +
                          "Valid pieces  : " + std::to_string(totalPieces - failedPiecesCount) + "\n" +
                          "Failed pieces : " + std::to_string(failedPiecesCount) + "\n";

    if (!corruptedFiles.empty()) {
        summary += "Affected files:\n";
        for (const auto& f : corruptedFiles) {
            summary += "  " + f + "\n";
        }
    }
    summary += "------------------------------\n";
    term.printVerbose(summary);

    return (failedPiecesCount > 0) ? 1 : 0;
}

// *** Main function
int main(int argc, char* argv[]) {
    // Ensure at least one argument is provided
    if (argc < 2) {
        std::cerr << "Error: No flags provided.\n";
        printHelp();
        return 1;
    }

    // Local variables
    const std::span<char*> args(argv, argc);
    bool doWrite = false, doMD5 = false, doTorrent = false;
    bool doSha1 = false, doSha256 = false, doSha512 = false;
    bool doBlake2 = false;
    std::string_view folderPath, safePath;
    int exitCode = 0;
    TerminalOutput term;

    // Parse command line arguments
    for (size_t i = 1; i < args.size(); ++i) {
        const std::string_view arg = args[i];
        if      (arg == "-V"  || arg == "--version") { printVersion(); return 0; }
        else if (arg == "-h"  || arg == "--help")    { printHelp();    return 0; }
        else if (arg == "-w"  || arg == "--write")   { doWrite   = true; }
        else if (arg == "-m"  || arg == "--md5")     { doMD5     = true; }
        else if (arg == "-s1" || arg == "--sha1")    { doSha1    = true; }
        else if (arg == "-s2" || arg == "--sha256")  { doSha256  = true; }
        else if (arg == "-s5" || arg == "--sha512")  { doSha512  = true; }
        else if (arg == "-b2" || arg == "--blake2")  { doBlake2  = true; }
        else if (arg == "-t"  || arg == "--torrent") { doTorrent = true; }
        else if (arg == "-v"  || arg == "--verbose") { term.mode = OutputMode::Verbose; }
        else if (arg == "-q"  || arg == "--quiet")   { term.mode = OutputMode::Quiet;   }
        // -p requires the path as the next argument
        else if (arg == "-p") {
            if (i + 1 < args.size()) {
                folderPath = args[++i];
            }
            else {
                std::cerr << "Error: Path missing\n"; return 1;
            }
        }
        // --path=<dir> inline form
        else if (arg.starts_with("--path=")) {
            folderPath = arg.substr(7);
            if (folderPath.empty()) {
                std::cerr << "Error: Path missing\n"; return 1;
            }
        }
        else {
            std::cerr << "Warning: Unknown flag " << arg << "\n"; printHelp(); return 1;
        }
    }

    // Validate required inputs and settings
    if (folderPath.empty()) {
        std::cerr << "Error: Path is required. Use -p <dir> or --path=<dir>\n";
        return 1;
    }
    if (!doMD5 && !doSha1 && !doSha256 && !doSha512 && !doBlake2 && !doTorrent) {
        std::cerr << "\nNo verification algorithm selected.\n";
        printHelp();
        return 1;
    }

    // Strip trailing slashes to prevent empty filename string issues
    safePath = folderPath;
    while (safePath.length() > 1 && (safePath.back() == '/' || safePath.back() == '\\')) {
        safePath.remove_suffix(1);
    }

    // Execute chosen algorithms based on user selection
    // Bitwise OR to ensure if any check fails, the final exitCode is 1
    if (doMD5)     { exitCode |= hashBotan(safePath, doWrite, "md5", term); }
    if (doSha1)    { exitCode |= hashBotan(safePath, doWrite, "sha1", term); }
    if (doSha256)  { exitCode |= hashBotan(safePath, doWrite, "sha256", term); }
    if (doSha512)  { exitCode |= hashBotan(safePath, doWrite, "sha512", term); }
    if (doBlake2)  { exitCode |= hashBotan(safePath, doWrite, "blake2", term); }
    if (doTorrent) { exitCode |= torrentCalc(safePath, term); }

    // Final Quiet Mode Output
    if (term.mode == OutputMode::Quiet) {
        std::cout << (exitCode == 0 ? "OK\n" : "Fail\n");
    }

    return exitCode;
}
