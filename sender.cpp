#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <sstream>
#include <vector>

#include "udp.hpp"
#include <algorithm>
#include <sys/time.h>

void sendText(int socket, const std::string& text) {
    size_t sent = 0;

    while (sent < text.size()) {
        ssize_t n = send(socket, text.data() + sent, text.size() - sent, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) throw std::runtime_error("Ошибка отправки по TCP");
        sent += n;
    }
}

class Sender {
    int tcp = -1;
    int udp = -1;

public:
    ~Sender() {
        close(tcp);
        close(udp);
    }

    void run(const char* ip, int port, int mbps, int seconds, const char* csvPath, int bufferBytes, int sleepUs) {
        tcp = socket(AF_INET, SOCK_STREAM, 0);
        udp = socket(AF_INET, SOCK_DGRAM, 0);
        if (tcp < 0 || udp < 0) throw std::runtime_error("Не удалось создать сокеты");

        if (bufferBytes && setsockopt(udp, SOL_SOCKET, SO_SNDBUF, &bufferBytes, sizeof(bufferBytes)) < 0)
            throw std::runtime_error("Не удалось изменить SO_SNDBUF");

        int sndbuf;
        socklen_t optionSize = sizeof(sndbuf);
        if (getsockopt(udp, SOL_SOCKET, SO_SNDBUF, &sndbuf, &optionSize) < 0)
            throw std::runtime_error("Не удалось прочитать SO_SNDBUF");

        timeval timeout{3, 0};

        if (setsockopt(tcp, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)))
            throw std::runtime_error("Ошибка таймаута TCP");

        sockaddr_in server{};
        server.sin_family = AF_INET;
        server.sin_port = htons(port);

        if (inet_pton(AF_INET, ip, &server.sin_addr) != 1)
            throw std::runtime_error("Нужен IPv4-адрес, например 127.0.0.1");

        if (connect(tcp, (sockaddr*)&server, sizeof(server)) < 0)
            throw std::runtime_error("Не удалось подключиться: сначала запусти приёмник");

        if (connect(udp, (sockaddr*)&server, sizeof(server)) < 0)
            throw std::runtime_error("Не удалось задать адрес назначения UDP");

        auto now = std::chrono::system_clock::now();

        auto microseconds = std::chrono::duration_cast<std::chrono::microseconds>(now.time_since_epoch());

        uint32_t runId = microseconds.count();

        const long long bitsPerPacket = 8LL * PACKET_SIZE;
        const long long bitsPerSecond = 1000000LL * mbps;

        long long planned = bitsPerSecond * seconds / bitsPerPacket;
        const auto packetInterval = std::chrono::nanoseconds(
            (bitsPerPacket * 1000000000LL + bitsPerSecond - 1) / bitsPerSecond
        );

        sleepUs = std::chrono::round<std::chrono::microseconds>(packetInterval).count();

        if (planned > MAX_PACKETS)
            throw std::runtime_error("Сократи длительность: максимум 50 млн пакетов");

        std::string config = std::to_string(runId) + " " + std::to_string(mbps) + " " +
                             std::to_string(seconds) + " " + std::to_string(planned) + " " +
                             std::to_string(sndbuf) + " " + std::to_string(sleepUs) + "\n";

        sendText(tcp, config);

        char ready;
        waitReadable(tcp);

        if (recv(tcp, &ready, 1, MSG_WAITALL) != 1 || ready != 'R')
            throw std::runtime_error("Приёмник не подтвердил готовность");

        char packet[PACKET_SIZE]{};
        uint32_t header[3] = {htonl(MAGIC), htonl(runId), 0};

        long long attempts = 0, sent = 0, errors = 0;
        auto start = Clock::now();
        double cpuStart = cpuSeconds(), sleepTime = 0;
        long long maxBatch = 0;
        std::vector<std::string> samples;
        double previousTime = 0;
        long long previousSent = 0;

        auto sample = [&]() {
            double t = std::chrono::duration<double>(Clock::now() - start).count();
            double epoch = std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();

            std::ostringstream row;
            row.precision(16);

            row << runId << ',' << epoch << ',' << t << ',' << t - previousTime << ',' << attempts << ','
                << sent << ',' << errors << ',' << (sent - previousSent) * PACKET_SIZE * 8.0 / (t - previousTime) / 1e6;

            samples.push_back(row.str());
            previousTime = t;
            previousSent = sent;
        };

        std::cout << "Отправка: " << mbps << " Мбит/с, " << seconds << " с" << std::endl;

        bool peerClosed = false;
        auto scheduled = start + packetInterval;
        auto nextPacket = scheduled;
        const auto spinWindow = std::chrono::microseconds(80);

        while (attempts < planned && !stopped && !peerClosed) {
            auto guard = (nextPacket == scheduled) ? spinWindow : 2 * spinWindow;
            auto wake = nextPacket - guard;
            auto before = Clock::now();
            auto now = before;

            if (before < wake) {
                std::this_thread::sleep_until(wake);
                now = Clock::now();
                sleepTime += std::chrono::duration<double>(now - before).count();
            }

            while (now < nextPacket && !stopped)
                now = Clock::now();

            if (stopped) break;

            header[2] = htonl(sent);
            std::memcpy(packet, header, sizeof(header));
            ++attempts;
            maxBatch = 1;

            if (send(udp, packet, sizeof(packet), MSG_DONTWAIT) == PACKET_SIZE) {
                ++sent;
            } else {
                if (errors == 0)
                    std::cerr << "Первая ошибка UDP: " << std::strerror(errno) << '\n';
                ++errors;
            }

            scheduled += packetInterval;
            nextPacket = std::max(scheduled, now + packetInterval / 2);

            if (std::chrono::duration<double>(Clock::now() - start).count() - previousTime >= 1) {
                sample();
                pollfd control{tcp, POLLIN, 0};
                peerClosed = poll(&control, 1, 0) > 0;
            }
        }

        sample();

        double elapsed = std::chrono::duration<double>(Clock::now() - start).count();
        double actualMbps = sent * PACKET_SIZE * 8.0 / elapsed / 1000000;

        double workTime = elapsed - sleepTime;
        double workPercent = 100 * workTime / elapsed;
        double cpuPercent = 100 * (cpuSeconds() - cpuStart) / elapsed;

        std::string status = stopped ? "interrupted" : peerClosed ? "peer_closed" : "complete";

        try {
            sendText(tcp, std::to_string(attempts) + " " + std::to_string(sent) + " " +
                          std::to_string(errors) + " " + std::to_string(elapsed) + " " + status + "\n");
        } catch (const std::exception&) {
            if (!stopped) status = "peer_closed";
        }

        auto csv = openCsv(csvPath, "run_id,target_mbps,packet_bytes,seconds,actual_seconds,planned,attempts,sent,send_errors,remaining,actual_mbps,sndbuf_actual,sleep_us,work_seconds,sleep_seconds,work_percent,cpu_percent,max_batch,status");

        csv << runId << ',' << mbps << ',' << PACKET_SIZE << ',' << seconds << ',' << elapsed << ','
            << planned << ',' << attempts << ',' << sent << ',' << errors << ','
            << planned - attempts << ',' << actualMbps << ',' << sndbuf << ',' << sleepUs << ','
            << workTime << ',' << sleepTime << ',' << workPercent << ',' << cpuPercent << ','
            << maxBatch << ',' << status << '\n';

        csv.close();
        if (!csv) throw std::runtime_error("Не удалось сохранить CSV");

        std::ofstream timeline(std::string(csvPath) + ".timeline.csv", std::ios::app);

        if (timeline.tellp() == 0)
            timeline << "run_id,unix_seconds,elapsed_seconds,interval_seconds,attempts,sent,send_errors,interval_mbps\n";

        for (const auto& row : samples) timeline << row << '\n';

        timeline.close();
        if (!timeline) throw std::runtime_error("Не удалось сохранить timeline CSV");

        std::cout << "Успешных отправок: " << sent << ", ошибок: " << errors
                  << "\nНе выполнено попыток: " << planned - attempts
                  << "\nФактическая скорость: " << actualMbps << " Мбит/с"
                  << "\nМетрики: " << csvPath << '\n';
    }
};

int main(int argc, char* argv[]) {
    if (argc < 5 || argc > 8) {
        std::cout << "Запуск: ./sender IP PORT MBPS SECONDS [CSV] [SNDBUF_BYTES] [SLEEP_US]\n"
                     "Пример: ./sender 127.0.0.1 5001 5 60\n";
        return 1;
    }

    try {
        setupSignals();

        int port = std::stoi(argv[2]), mbps = std::stoi(argv[3]), seconds = std::stoi(argv[4]);

        if (port < 1 || port > 65535 || mbps < 1 || mbps > 1000 || seconds < 1 || seconds > 3600)
            throw std::runtime_error("Порт: 1–65535; скорость: 1–1000 Мбит/с; длительность: 1–3600 с");

        Sender sender;
        int bufferBytes = argc >= 7 ? std::stoi(argv[6]) : 0;

        if (bufferBytes < 0)
            throw std::runtime_error("Размер буфера не может быть отрицательным");

        int sleepUs = argc == 8 ? std::stoi(argv[7]) : 1000;

        if (sleepUs < 1 || sleepUs > 1000000)
            throw std::runtime_error("Пауза: 1–1000000 мкс");

        sender.run(argv[1], port, mbps, seconds, argc >= 6 ? argv[5] : "sender-v2.csv", bufferBytes, sleepUs);
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}