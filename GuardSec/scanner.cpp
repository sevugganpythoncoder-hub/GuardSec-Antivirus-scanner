#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <cmath>
#include <filesystem>
#include <algorithm>
#include <cstdlib>
#include <windows.h>

namespace fs = std::filesystem;

typedef void(*ProgressCallback)(const char*, int);

bool EnableBackupPrivilege() {
    HANDLE hToken;
    TOKEN_PRIVILEGES tp;
    LUID luid;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return false;
    }

    if (!LookupPrivilegeValue(NULL, SE_BACKUP_NAME, &luid)) {
        CloseHandle(hToken);
        return false;
    }

    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    if (!AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), NULL, NULL)) {
        CloseHandle(hToken);
        return false;
    }

    CloseHandle(hToken);
    return GetLastError() == ERROR_SUCCESS;
}

double calculate_entropy(const std::string& filepath) {
    HANDLE hFile = CreateFileA(
        filepath.c_str(), 
        GENERIC_READ, 
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 
        NULL, 
        OPEN_EXISTING, 
        FILE_FLAG_BACKUP_SEMANTICS, 
        NULL
    );

    if (hFile == INVALID_HANDLE_VALUE) return 0.0;

    std::vector<uint64_t> frequencies(256, 0);
    uint64_t total_bytes = 0;
    char buffer[4096];
    DWORD bytes_read;

    while (ReadFile(hFile, buffer, sizeof(buffer), &bytes_read, NULL) && bytes_read > 0) {
        total_bytes += bytes_read;
        for (DWORD i = 0; i < bytes_read; ++i) {
            frequencies[static_cast<unsigned char>(buffer[i])]++;
        }
    }

    CloseHandle(hFile);

    if (total_bytes == 0) return 0.0;

    double entropy = 0.0;
    for (int i = 0; i < 256; ++i) {
        if (frequencies[i] > 0) {
            double p = static_cast<double>(frequencies[i]) / total_bytes;
            entropy -= p * std::log2(p);
        }
    }
    return entropy;
}

bool check_file(const std::string& filepath, double threshold) {
    try {
        std::error_code ec;
        if (!fs::exists(filepath, ec) || !fs::is_regular_file(filepath, ec)) return false;
        
        uint64_t file_size = fs::file_size(filepath, ec);
        if (ec || file_size < 1024 || file_size > (25 * 1024 * 1024)) return false;

        double entropy = calculate_entropy(filepath);
        if (entropy > threshold) {
            HANDLE hFile = CreateFileA(
                filepath.c_str(), 
                GENERIC_READ, 
                FILE_SHARE_READ, 
                NULL, 
                OPEN_EXISTING, 
                FILE_FLAG_BACKUP_SEMANTICS, 
                NULL
            );
            
            if (hFile != INVALID_HANDLE_VALUE) {
                char magic[4];
                DWORD bytes_read;
                if (ReadFile(hFile, magic, 4, &bytes_read, NULL) && bytes_read == 4) {
                    if (magic[0] == 'M' && magic[1] == 'Z') {
                        CloseHandle(hFile);
                        return true;
                    }
                }
                CloseHandle(hFile);
            }
        }
    } catch (...) {}
    return false;
}

void scan_directory_recursive(const fs::path& current_path, std::vector<fs::path>& targets, int max_files, int* stop_flag) {
    if (*stop_flag) return;
    if (max_files > 0 && targets.size() >= static_cast<size_t>(max_files)) return;

    std::error_code ec;
    auto it = fs::directory_iterator(current_path, fs::directory_options::skip_permission_denied, ec);
    if (ec) return;

    for (const auto& entry : it) {
        if (*stop_flag) return;
        
        try {
            fs::file_status status = entry.status(ec);
            if (ec || fs::is_symlink(status)) continue;

            if (entry.is_regular_file(ec)) {
                targets.push_back(entry.path());
                if (max_files > 0 && targets.size() >= static_cast<size_t>(max_files)) return;
            } else if (entry.is_directory(ec)) {
                scan_directory_recursive(entry.path(), targets, max_files, stop_flag);
            }
        } catch (...) {}
    }
}

extern "C" {
    int isolate_network_interfaces() {
        int result = std::system("wmic path win32_networkadapter where \"NetConnectionStatus=2\" call disable >nul 2>&1");
        return (result == 0) ? 0 : -1;
    }

    void execute_system_scan(const char* target_path, double threshold, int max_files, ProgressCallback callback, int* stop_flag) {
        try {
            EnableBackupPrivilege();

            fs::path root(target_path);
            std::error_code ec;
            if (!fs::exists(root, ec)) return;

            std::vector<fs::path> targets;
            if (fs::is_regular_file(root, ec)) {
                targets.push_back(root);
            } else {
                scan_directory_recursive(root, targets, max_files, stop_flag);
            }

            int total = targets.size();
            if (total == 0) return;

            for (int i = 0; i < total; ++i) {
                if (*stop_flag) break;
                std::string current_file = targets[i].string();
                
                bool is_malicious = check_file(current_file, threshold);
                int progress_percent = static_cast<int>((static_cast<double>(i + 1) / total) * 100);
                
                if (is_malicious) {
                    callback(current_file.c_str(), -progress_percent); 
                } else {
                    callback(current_file.c_str(), progress_percent);
                }
            }
        } catch (...) {}
    }
}