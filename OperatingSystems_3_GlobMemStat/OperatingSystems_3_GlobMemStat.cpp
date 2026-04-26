#include <windows.h>
#include <psapi.h>
#include <iostream>
#include <iomanip>
#include <string>
#include <vector>
#include <algorithm>
#include <sstream>

#pragma comment(lib, "psapi.lib")

using namespace std;

class WindowsMemoryAnalyzer {
private:
    // Вспомогательная функция для вывода диаграммы загрузки
    void DrawProgressBar(const string& title, DWORDLONG used, DWORDLONG total, int width = 50) {
        if (total == 0) return;

        double percent = (double)used / total * 100.0;
        int filled = (int)(percent * width / 100.0);

        cout << "\n" << title << "\n";
        cout << "[";
        for (int i = 0; i < filled; i++) cout << "#";
        for (int i = filled; i < width; i++) cout << ".";
        cout << "] ";
        cout << fixed << setprecision(1) << percent << "%\n";
        cout << "Used: " << FormatBytes(used) << " of " << FormatBytes(total) << "\n";
    }

    string FormatBytes(DWORDLONG bytes) {
        const DWORDLONG GB = 1024ULL * 1024 * 1024;
        const DWORDLONG MB = 1024 * 1024;
        const DWORDLONG KB = 1024;

        char buffer[50];
        if (bytes >= GB)
            sprintf_s(buffer, "%.2f GB", (double)bytes / GB);
        else if (bytes >= MB)
            sprintf_s(buffer, "%.2f MB", (double)bytes / MB);
        else if (bytes >= KB)
            sprintf_s(buffer, "%.2f KB", (double)bytes / KB);
        else
            sprintf_s(buffer, "%llu B", bytes);

        return string(buffer);
    }

    string GetStateString(DWORD state) {
        switch (state) {
        case MEM_COMMIT:   return "Committed";
        case MEM_RESERVE:  return "Reserved";
        case MEM_FREE:     return "Free";
        default:           return "Unknown";
        }
    }

    string GetTypeString(DWORD type) {
        switch (type) {
        case MEM_IMAGE:    return "Image";
        case MEM_MAPPED:   return "Mapped";
        case MEM_PRIVATE:  return "Private";
        default:           return "Unknown";
        }
    }

    string GetProtectString(DWORD protect) {
        switch (protect & 0xFF) {
        case PAGE_NOACCESS:          return "No Access";
        case PAGE_READONLY:          return "Read Only";
        case PAGE_READWRITE:         return "Read/Write";
        case PAGE_WRITECOPY:         return "Write Copy";
        case PAGE_EXECUTE:           return "Execute";
        case PAGE_EXECUTE_READ:      return "Execute/Read";
        case PAGE_EXECUTE_READWRITE: return "Execute/Read/Write";
        case PAGE_EXECUTE_WRITECOPY: return "Execute/Write Copy";
        default: return "Other";
        }
    }

public:
    // Задание 1: Информация о памяти с диаграммами
    void ShowGlobalMemoryStatus() {
        cout << "System memory information\n";

        MEMORYSTATUSEX memStatus;
        memStatus.dwLength = sizeof(memStatus);

        if (!GlobalMemoryStatusEx(&memStatus)) {
            cout << "Error getting memory information\n";
            return;
        }

        cout << "\n Main Information: \n";
        cout << "Memory load: " << memStatus.dwMemoryLoad << "%\n";
        cout << "Total physical memory: " << FormatBytes(memStatus.ullTotalPhys) << "\n";
        cout << "Available physical memory: " << FormatBytes(memStatus.ullAvailPhys) << "\n";
        cout << "Total page file: " << FormatBytes(memStatus.ullTotalPageFile) << "\n";
        cout << "Available page file: " << FormatBytes(memStatus.ullAvailPageFile) << "\n";
        cout << "Total virtual address space: " << FormatBytes(memStatus.ullTotalVirtual) << "\n";
        cout << "Available virtual address space: " << FormatBytes(memStatus.ullAvailVirtual) << "\n";

        // Диаграммы
        DrawProgressBar("Physical memory:",
            memStatus.ullTotalPhys - memStatus.ullAvailPhys,
            memStatus.ullTotalPhys);

        DrawProgressBar("Page file:",
            memStatus.ullTotalPageFile - memStatus.ullAvailPageFile,
            memStatus.ullTotalPageFile);

        DrawProgressBar("Virtual memory:",
            memStatus.ullTotalVirtual - memStatus.ullAvailVirtual,
            memStatus.ullTotalVirtual);
    }

    // Функция для получения списка процессов
    vector<pair<DWORD, string>> GetProcessList() {
        vector<pair<DWORD, string>> processes;
        DWORD processesList[1024], bytesReturned;

        if (!EnumProcesses(processesList, sizeof(processesList), &bytesReturned))
            return processes;

        DWORD numProcesses = bytesReturned / sizeof(DWORD);

        for (DWORD i = 0; i < numProcesses; i++) {
            if (processesList[i] != 0) {
                HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, processesList[i]);
                if (hProcess) {
                    char processName[MAX_PATH] = "<unknown>";
                    HMODULE hMod;
                    DWORD cbNeeded;

                    if (EnumProcessModules(hProcess, &hMod, sizeof(hMod), &cbNeeded)) {
                        GetModuleBaseNameA(hProcess, hMod, processName, sizeof(processName));
                    }

                    processes.push_back({ processesList[i], string(processName) });
                    CloseHandle(hProcess);
                }
            }
        }

        return processes;
    }

    // Задание 2: Карта виртуальной памяти для процесса
    void ShowVirtualMemoryMap(DWORD pid) {
        cout << "Virtual memory map for process PID: " << pid << "\n";

        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProcess) {
            cout << "Failed to open process. Administrator rights may be required.\n";
            return;
        }

        // Получаем имя процесса
        char processName[MAX_PATH] = "Unknown";
        HMODULE hMod;
        DWORD cbNeeded;
        if (EnumProcessModules(hProcess, &hMod, sizeof(hMod), &cbNeeded)) {
            GetModuleBaseNameA(hProcess, hMod, processName, sizeof(processName));
        }
        cout << "Process name: " << processName << "\n";

        struct Stats {
            DWORDLONG reserved = 0, committed = 0, free = 0;
            DWORDLONG image = 0, mapped = 0, private_mem = 0;
        } stats;

        cout << "\n" << left
            << setw(18) << "Start Address"
            << setw(18) << "End Address"
            << setw(12) << "Size"
            << setw(20) << "State"
            << setw(18) << "Type"
            << "Protect\n";

        SYSTEM_INFO sysInfo;
        GetSystemInfo(&sysInfo);

        unsigned char* address = (unsigned char*)sysInfo.lpMinimumApplicationAddress;
        unsigned char* maxAddress = (unsigned char*)sysInfo.lpMaximumApplicationAddress;

        int regionCount = 0;
        const int MAX_REGIONS = 100;

        while (address < maxAddress && regionCount < MAX_REGIONS) {
            MEMORY_BASIC_INFORMATION mbi;
            SIZE_T result = VirtualQueryEx(hProcess, address, &mbi, sizeof(mbi));

            if (result == 0) break;

            // Подсчет статистики
            if (mbi.State == MEM_RESERVE)
                stats.reserved += mbi.RegionSize;
            else if (mbi.State == MEM_COMMIT)
                stats.committed += mbi.RegionSize;
            else if (mbi.State == MEM_FREE)
                stats.free += mbi.RegionSize;

            if (mbi.Type == MEM_IMAGE)
                stats.image += mbi.RegionSize;
            else if (mbi.Type == MEM_MAPPED)
                stats.mapped += mbi.RegionSize;
            else if (mbi.Type == MEM_PRIVATE)
                stats.private_mem += mbi.RegionSize;

            // Выводим только не-свободные области
            if (mbi.State != MEM_FREE) {
                DWORDLONG size = mbi.RegionSize;
                unsigned char* end = address + size - 1;

                char startAddr[20], endAddr[20];
                sprintf_s(startAddr, "0x%08llX", (DWORDLONG)address);
                sprintf_s(endAddr, "0x%08llX", (DWORDLONG)end);

                cout << left
                    << setw(18) << startAddr
                    << setw(18) << endAddr
                    << setw(12) << FormatBytes(size)
                    << setw(20) << GetStateString(mbi.State)
                    << setw(18) << GetTypeString(mbi.Type)
                    << GetProtectString(mbi.Protect) << "\n";
                regionCount++;
            }

            address += mbi.RegionSize;
        }

        if (regionCount >= MAX_REGIONS) {
            cout << "\n... and more (showing first " << MAX_REGIONS << " regions)\n";
        }

        // Вывод статистики
        cout << "Memory Statistic\n";
        cout << "By state:\n";
        cout << "  Reserved:  " << FormatBytes(stats.reserved) << "\n";
        cout << "  Committed: " << FormatBytes(stats.committed) << "\n";
        cout << "  Free:      " << FormatBytes(stats.free) << "\n";
        cout << "\nBy type:\n";
        cout << "  Image:   " << FormatBytes(stats.image) << "\n";
        cout << "  Mapped:  " << FormatBytes(stats.mapped) << "\n";
        cout << "  Private: " << FormatBytes(stats.private_mem) << "\n";

        DWORDLONG total = stats.reserved + stats.committed + stats.free;
        cout << "\nTotal scanned memory: " << FormatBytes(total) << "\n";

        CloseHandle(hProcess);
    }

    // Интерактивный выбор процесса
    DWORD SelectProcess() {
        auto processes = GetProcessList();

        if (processes.empty()) {
            cout << "Failed to get process list\n";
            return 0;
        }

        // Сортируем по имени
        sort(processes.begin(), processes.end(),
            [](const auto& a, const auto& b) { return a.second < b.second; });

        cout << "\nProcess: \n";
        cout << left << setw(8) << "PID" << "Process Name\n";
        cout << string(50, '-') << "\n";

        int count = 0;
        for (const auto& proc : processes) {
            if (count++ < 50) {
                cout << setw(8) << proc.first << proc.second << "\n";
            }
        }

        if (processes.size() > 50) {
            cout << "... and " << (processes.size() - 50) << " more processes\n";
        }

        cout << "\nEnter PID for analysis (or 0 for current process): ";
        DWORD pid;
        cin >> pid;

        if (pid == 0) {
            pid = GetCurrentProcessId();
            cout << "Selected current process (PID: " << pid << ")\n";
        }

        return pid;
    }
};

int main() {

    WindowsMemoryAnalyzer analyzer;

    analyzer.ShowGlobalMemoryStatus();


    DWORD pid = analyzer.SelectProcess();
    if (pid > 0) {
        analyzer.ShowVirtualMemoryMap(pid);
    }


    return 0;
}
