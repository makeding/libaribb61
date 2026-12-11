#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>
#include "stream_test_support.h"

static std::vector<uint8_t> fixture_stream(bool encrypted)
{
    const auto cat = aribb61_test::make_signaling_tlv(0, 1, 1,
        aribb61_test::make_mmt_section_message(0x8001, aribb61_test::make_cat(1, 0x1234, 0x43, 1, 1)));
    const std::vector<uint8_t> payload = {1,2,3,4,5,6,0,17,static_cast<uint8_t>(encrypted ? 1 : 0xff),2,3,2,
        0,0,0,0,0,0,1,0,4,0x1b,0x28,0x4a,0x41};
    const auto mail = aribb61_test::make_signaling_tlv(0, 0x43, 2,
        aribb61_test::make_mmt_section_message(0x8000, aribb61_test::make_section(0x85, payload)));
    std::vector<uint8_t> result(cat);
    result.insert(result.end(), mail.begin(), mail.end());
    return result;
}

int main(int argc, char **argv)
{
    if (argc != 2) return 1;
    const bool encrypted = std::strcmp(argv[1], "--emit-encrypted") == 0;
    const auto stream = fixture_stream(encrypted);
    if (std::strcmp(argv[1], "--emit") == 0 || encrypted) {
        return std::fwrite(stream.data(), 1, stream.size(), stdout) == stream.size() ? 0 : 1;
    }
    int input[2], output[2], events[2];
    if (pipe(input) || pipe(output) || pipe(events)) return 1;
    const pid_t pid = fork();
    if (pid == 0) {
        dup2(input[0], STDIN_FILENO);
        dup2(output[1], STDOUT_FILENO);
        dup2(events[1], 3);
        for (int fd : {input[0], input[1], output[0], output[1], events[0], events[1]})
            if (fd > 3) close(fd);
        setenv("MIRAKURUN_MAIL_FD", "3", 1);
        execl(argv[1], argv[1], static_cast<char *>(nullptr));
        _exit(127);
    }
    if (pid < 0) return 1;
    close(input[0]); close(output[1]); close(events[1]);
    if (write(input[1], stream.data(), stream.size()) != static_cast<ssize_t>(stream.size())) return 1;
    close(input[1]);
    std::string event_text;
    std::array<char, 1024> buffer{};
    ssize_t n;
    while ((n = read(events[0], buffer.data(), buffer.size())) > 0) event_text.append(buffer.data(), n);
    close(events[0]);
    std::vector<uint8_t> actual;
    while ((n = read(output[0], buffer.data(), buffer.size())) > 0)
        actual.insert(actual.end(), buffer.begin(), buffer.begin() + n);
    close(output[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 || actual != stream ||
        event_text.find("\"ready\":true") == std::string::npos ||
        event_text.find("\"cardId\":\"010203040506\"") == std::string::npos ||
        event_text.find("\"data\":\"0000000000000100041b284a41\"") == std::string::npos) {
        std::fprintf(stderr, "decoder output or mailbox event mismatch: %s\n", event_text.c_str());
        return 1;
    }
    return 0;
}
