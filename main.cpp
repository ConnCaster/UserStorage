#include <sys/types.h>
#include <grp.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>

#include <chrono>
#include <thread>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>
#include <charconv>

std::optional<unsigned long> ParseUnsignedLong(const std::string& value) {
    if (value.empty()) {
        return std::nullopt;
    }

    unsigned long result{};

    auto [ptr, ec] = std::from_chars(
        value.data(),
        value.data() + value.size(),
        result
    );

    if (ec != std::errc{} || ptr != value.data() + value.size()) {
        return std::nullopt;
    }

    return result;
}

std::optional<std::vector<gid_t>> GetUserGroups(const std::string& username, gid_t gid) {
    int ngroups = 0;

    // Первый вызов: узнаём нужный размер.
    getgrouplist(username.c_str(), gid, nullptr, &ngroups);
    if (ngroups <= 0) {
        return std::vector<gid_t>{gid};
    }

    std::vector<gid_t> groups(static_cast<size_t>(ngroups));

    // Второй вызов: реально получаем группы.
    int result = getgrouplist(
        username.c_str(),
        gid,
        groups.data(),
        &ngroups
    );

    if (result == -1) {
        return std::nullopt;
    }

    if (ngroups < 0 || static_cast<size_t>(ngroups) > groups.size()) {
        return std::nullopt;
    }

    groups.resize(static_cast<size_t>(ngroups));
    return groups;
}

std::optional<std::string> RunGetentPasswd(uid_t uid, std::chrono::milliseconds timeout) {
    int pipe_fd[2];

    if (pipe(pipe_fd) == -1) {
        return std::nullopt;
    }

    pid_t pid = fork();

    if (pid == -1) {
        close(pipe_fd[0]);
        close(pipe_fd[1]);
        return std::nullopt;
    }

    if (pid == 0) {
        close(pipe_fd[0]);

        dup2(pipe_fd[1], STDOUT_FILENO);
        close(pipe_fd[1]);

        std::string uid_str = std::to_string(uid);

        execlp("getent", "getent", "passwd", uid_str.c_str(), nullptr);

        _exit(127);
    }

    close(pipe_fd[1]);

    auto deadline = std::chrono::steady_clock::now() + timeout;

    int status = 0;

    while (true) {
        pid_t result = waitpid(pid, &status, WNOHANG);

        if (result == pid) {
            break;
        }

        if (result == -1) {
            close(pipe_fd[0]);
            return std::nullopt;
        }

        if (std::chrono::steady_clock::now() >= deadline) {
            kill(pid, SIGKILL);
            waitpid(pid, nullptr, 0);
            close(pipe_fd[0]);
            return std::nullopt;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        close(pipe_fd[0]);
        return std::nullopt;
    }

    std::string output;
    char buffer[4096];

    while (true) {
        ssize_t n = read(pipe_fd[0], buffer, sizeof(buffer));

        if (n > 0) {
            output.append(buffer, static_cast<size_t>(n));
        } else if (n == 0) {
            break;
        } else {
            close(pipe_fd[0]);
            return std::nullopt;
        }
    }

    close(pipe_fd[0]);

    if (!output.empty() && output.back() == '\n') {
        output.pop_back();
    }

    if (output.empty()) {
        return std::nullopt;
    }

    return output;
}

// ===================================================================

struct User {
    uid_t uid_{};
    gid_t gid_{};
    std::vector<gid_t> gid_list_{};
    std::string username_{};
    std::optional<bool> is_locked_{std::nullopt};

    std::string GetString() const {
        std::ostringstream out;

        out << "uid=" << uid_
                << "\t\tgid=" << gid_
                << "\tusername=" << username_
                << "\tis_locked=";

        if (is_locked_.has_value()) {
            out << std::boolalpha << is_locked_.value();
        } else {
            out << "unknown";
        }

        out << "\tgid_list=";

        for (gid_t gid: gid_list_) {
            out << " " << gid;
        }

        return out.str();
    }
};

using UsersList = std::vector<User>;
using UsersMap = std::unordered_map<uid_t, User>;

// =========== Passwd parser ===========================
namespace {
    std::optional<User> ParsePasswdLine(const std::string &passwd_line) {
        std::stringstream ss(passwd_line);
        std::string token{};
        std::vector<std::string> tokens{};
        while (std::getline(ss, token, ':')) {
            tokens.push_back(token);
        }
        if (tokens.size() != 7) {
            return std::nullopt;
        }

        User user{};
        user.username_ = tokens[0];

        auto uid = ParseUnsignedLong(tokens[2]);
        auto gid = ParseUnsignedLong(tokens[3]);
        if (!uid.has_value() || !gid.has_value()) {
            return std::nullopt;
        }
        user.uid_ = uid.value();
        user.gid_ = gid.value();

        auto user_groups = GetUserGroups(user.username_, user.gid_);
        if (user_groups.has_value()) {
            user.gid_list_ = std::move(user_groups.value());
        } else {
            user.gid_list_.push_back(user.gid_);
        }

        return user;
    }
}

class PasswdParser {
public:
    PasswdParser() = default;
    ~PasswdParser() = default;

    UsersMap Parse() const {
        std::ifstream passwd_file(kPasswdPath);
        if (!passwd_file.is_open()) {
            std::cerr << "Failed to open /etc/passwd" << std::endl;
            return {};
        }
        UsersMap users{};
        std::string passwd_line;
        while (std::getline(passwd_file, passwd_line)) {
            if (passwd_line.empty()) {
                continue;
            }
            std::optional<User> user = ParsePasswdLine(passwd_line);
            if (user.has_value()) {
                users.emplace(user->uid_, user.value());
            }
        }

        return users;
    }

private:
    const std::filesystem::path kPasswdPath{"/etc/passwd"};
};

// =========== Shadow parser ===========================
namespace {
    struct ShadowUser {
        std::string username_{};
        bool is_locked_{false};
    };

    using ShadowUserMap = std::unordered_map<std::string, ShadowUser>;

    std::optional<ShadowUser> ParseShadowLine(const std::string &passwd_line) {
        std::stringstream ss(passwd_line);
        std::string token{};
        std::vector<std::string> tokens{};
        while (std::getline(ss, token, ':')) {
            tokens.push_back(token);
        }
        if (tokens.size() < 2) {
            return std::nullopt;
        }

        ShadowUser shadow_user{};
        shadow_user.username_ = tokens[0];

        const std::string &password_field = tokens[1];
        shadow_user.is_locked_ = !password_field.empty() && (password_field.front() == '!' || password_field.front() == '*');

        return shadow_user;
    }
}

class ShadowParser {
public:
    ShadowParser() = default;
    ~ShadowParser() = default;

    ShadowUserMap Parse() const {
        std::ifstream shadow_file(kShadowPath);
        if (!shadow_file.is_open()) {
            std::cerr << "Failed to open /etc/shadow" << std::endl;
            return {};
        }
        ShadowUserMap shadow_users{};
        std::string passwd_line;
        while (std::getline(shadow_file, passwd_line)) {
            if (passwd_line.empty()) {
                continue;
            }
            std::optional<ShadowUser> user = ParseShadowLine(passwd_line);
            if (user.has_value()) {
                shadow_users.emplace(user->username_, user.value());
            }
        }

        return shadow_users;
    }

private:
    const std::filesystem::path kShadowPath{"/etc/shadow"};
};

// ============ UserStorage ==========================
class IUserStorage {
public:
    virtual ~IUserStorage() = default;

    virtual void Init() = 0;
    virtual std::optional<User> Get(uid_t uid) const = 0;
    virtual UsersList GetList() const = 0;
};

class UserStorage : public IUserStorage {
public:
    UserStorage() = default;
    ~UserStorage() override = default;

    void Init() override {
        PasswdParser passwd_parser;
        ShadowParser shadow_parser;

        UsersMap parsed_users = passwd_parser.Parse();
        ShadowUserMap shadow_users = shadow_parser.Parse();

        for (auto& [uid, user] : parsed_users) {
            auto it = shadow_users.find(user.username_);
            if (it != shadow_users.end()) {
                user.is_locked_ = it->second.is_locked_;
            }
        }

        {
            std::unique_lock lock(mutex_);
            users_ = std::move(parsed_users);
        }
    }

    std::optional<User> Get(uid_t uid) const override {
        {
            std::shared_lock lock(mutex_);
            auto it = users_.find(uid);
            if (it != users_.end()) {
                return it->second;
            }
        }

        // lock уже отпущен
        auto passwd_line = RunGetentPasswd(uid, std::chrono::seconds(3));
        if (!passwd_line) {
            return std::nullopt;
        }

        return ParsePasswdLine(passwd_line.value());
    }

    UsersList GetList() const override {
        UsersList users; {
            std::shared_lock lock(mutex_);
            users.reserve(users_.size());
            std::transform(users_.begin(), users_.end(), std::back_inserter(users), [](const auto &kv) {
                return kv.second;
            });
        }

        std::sort(users.begin(), users.end(), [](const auto &l_user, const auto &r_user) {
            return l_user.uid_ < r_user.uid_;
        });
        return users;
    }

    void PrintUsers() const {
        auto users = GetList();
        for (const User& user : users) {
            std::cout << user.GetString() << std::endl;
        }
    }

private:
    UsersMap users_;
    mutable std::shared_mutex mutex_;
};

int main() {
    UserStorage user_storage;
    user_storage.Init();
    user_storage.PrintUsers();
    return 0;
}
