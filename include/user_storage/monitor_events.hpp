#pragma once

#include <sys/types.h>

#include <chrono>
#include <string>
#include <vector>

namespace monitoring {

/**
 * @brief Категория источника события мониторинга.
 *
 * Указывает, из какой подсистемы пришло событие. Используется как тэг
 * для быстрого диспатча и для @c static_pointer_cast в соответствующий
 * подкласс MonitorEvent.
 */
enum class SourceType {
    Network,  ///< Источник сетевого трафика (см. NetworkEvent).
    Fs,       ///< Источник событий файловой системы (см. FsEvent).
    Process,  ///< Источник событий процессов (см. ProcessEvent).
    Auth,     ///< Источник событий авторизации (см. AuthEvent).
    Users,    ///< Источник событий работы с пользователями и группами (см. UsersEvent).
    SysSwSettings,  ///< Источник событий изменения настроек системного ПО (см. SysSwSettingsEvent).
    Scheduler,      ///< Источник событий изменения заданий планировщика cron (см. SchedulerEvent).
    Hardware,  ///< Источник событий изменения аппаратного обеспечения (см. HardwareEvent).
    Autostart, ///< Источник событий изменения автозапуска (см. AutostartEvent).
    Software,  ///< Источник событий изменения программного обеспечения (см. SoftwareEvent).
    CmdProcess ///< Источник событий процессов командной строки (см. CmdProcessEvent).
};

/**
 * @brief Конкретный тип события внутри своего источника.
 *
 * Описывает, что именно произошло (например, открытие соединения,
 * завершение процесса, неудачная попытка входа). Значения сгруппированы
 * по SourceType, но enum общий — это упрощает логирование и
 * хранение «сырых» значений.
 *
 * Базовый тип @c int зафиксирован, чтобы безопасно сериализовать значения
 * во внешние системы (БД, логи, метрики).
 */
enum class EventType : int {
    Unknown = 0,                    ///< Тип события не задан.

    // Network ---------------------------------------------------------------
    NetworkConnectionOpened = 100,  ///< Установлено новое сетевое соединение.
    NetworkConnectionClosed,        ///< Сетевое соединение закрыто.

    // Fs --------------------------------------------------------------------
    FsFileCreate = 200,             ///< Создание файла
    FsDirCreate,                    ///< Создание директории
    FsFileRead,                     ///< Чтение файла
    FsDirRead,                      ///< Чтение директории
    FsFileChange,                   ///< Изменение содержимого файла
    FsFileRemove,                   ///< Удаление файла
    FsDirRemove,                    ///< Удаление директории
    FsFileRename,                   ///< Переименование файла
    FsDirRename,                    ///< Переименование директории
    FsFileMove,                     ///< Перемещение файла
    FsDirMove,                      ///< Перемещение директории

    // Process ---------------------------------------------------------------
    ProcessStart = 300,             ///< Запуск процесса.
    ProcessStop,                    ///< Завершение процесса.
    ProcessPause,                   ///< Приостановка процесса.
    ProcessResume,                  ///< Возобновление процесса.

    // Auth ------------------------------------------------------------------
    AuthLogin = 400,                ///< Успешный вход пользователя.

    // Users -----------------------------------------------------------------
    UsersAccountCreate = 500,       ///< Создание учетной записи.
    UsersGroupCreate,               ///< Создание группы.
    UsersAccountChange,             ///< Изменение учетной записи.
    UsersGroupChange,               ///< Изменение группы.
    UsersAccountRemove,             ///< Удаление учетной записи.
    UsersGroupRemove,               ///< Удаление группы.
    UsersPasswordChange,            ///< Изменение пароля учетной записи.
    UsersAccountBlock,              ///< Блокирование учетной записи.
    UsersAccountUnblock,            ///< Разблокирование учетной записи.

    // SwSettings ------------------------------------------------------------
    SysSwSettingsChange = 600,      ///< Изменение настроек системного ПО.

    // Scheduler -------------------------------------------------------------
    SchedulerTaskCreate = 700,      ///< Создание задания планировщика.
    SchedulerTaskChange,            ///< Изменение задания планировщика.
    SchedulerTaskRemove,            ///< Удаление задания планировщика.

    // Hardware --------------------------------------------------------------
    HardwareAdd = 800,            ///< Устройство подключено / обнаружено ядром.
    HardwareRemove,                 ///< Устройство отключено / удалено.
    HardwareChange,                 ///< Параметры устройства изменились.

    // Autostart -------------------------------------------------------------
    AutostartCreateTask = 900,      ///< Создание задания автозапуска.
    AutostartRemoveTask,            ///< Удаление задания автозапуска.

    // Software --------------------------------------------------------------
    SoftwarePackageInstall = 1000,  ///< Установка пакета.
    SoftwarePackageRemove,          ///< Удаление пакета.
    SoftwarePackageUpdate,          ///< Обновление пакета (функциональность требует доработки).

    // CmdProcess ------------------------------------------------------------
    CmdProcessExecute = 1100        ///< Запуск процесса в командной строке.
};

/**
 * @brief Базовое событие мониторинга.
 *
 * Содержит набор полей, общий для всех категорий событий. Конкретные
 * подклассы добавляют поля, специфичные для своего источника.
 *
 * Поле src_type заполняется конструктором каждого подкласса, поэтому
 * его безопасно использовать как тэг для @c static_pointer_cast в
 * соответствующий подтип. Поле type описывает конкретное событие
 * внутри источника и заполняется производителем явно.
 */
struct MonitorEvent {
    pid_t pid{0};                                        ///< PID процесса-источника события.
    pid_t ppid{0};                                       ///< PID родительского процесса.
    uid_t uid{0};                                        ///< UID процесса
    uid_t euid{0};                                       ///< EUID процесса
    std::chrono::system_clock::time_point timestamp{};   ///< Момент возникновения события.
    SourceType src_type = SourceType::Process;           ///< Источник события (тэг подтипа).
    EventType type = EventType::Unknown;                 ///< Конкретный тип события.
    int result = 0;                                      ///< Результат события

    virtual ~MonitorEvent() = default;
    virtual std::string GetStr() const;
};

/**
 * @brief Событие сетевого трафика.
 *
 * Создаётся источниками, отслеживающими сетевую активность.
 */
struct NetworkEvent : MonitorEvent {
    std::string src_addr;     ///< IP-адрес источника.
    std::string dst_addr;     ///< IP-адрес получателя.
    uint16_t src_port = 0;    ///< Порт источника.
    uint16_t dst_port = 0;    ///< Порт получателя.
    uint8_t protocol = 0;     ///< Номер протокола.
    uint64_t bytes = 0;       ///< Объём переданных данных в байтах.

    NetworkEvent() { src_type = SourceType::Network; }

    virtual std::string GetStr() const override;
};

/**
 * @brief Событие файловой системы.
 */
struct FsEvent : MonitorEvent {
    std::string path;        ///< Путь к файлу/директории.
    std::string old_path;    ///< Путь к файлу ДО перемещения/переименование
    std::string new_path;    ///< Путь к файлу ПОСЛЕ перемещения/переименование
    std::string op;          ///< Имя операции (open, read, write, unlink и т.д.).
    int flags = 0;           ///< Флаги операции (например, флаги open()).

    FsEvent() { src_type = SourceType::Fs; }

    virtual std::string GetStr() const override;
};


/**
 * @brief Событие жизненного цикла процесса (запуск, завершение и т.п.).
 */
struct ProcessEvent : MonitorEvent {
    std::string exe_name;           ///< Имя исполняемого файла.
    std::string exe_path;           ///< Путь к исполняемому файлу.
    std::vector<std::string> argv;  ///< Аргументы запуска.
    int exit_code = 0;              ///< Код выхода (для событий завершения).

    ProcessEvent() { src_type = SourceType::Process; }

    virtual std::string GetStr() const override;
};

/**
 * @brief Событие авторизации пользователя.
 */
struct AuthEvent : MonitorEvent {
    uid_t uid = 0;        ///< UID пользователя, для которого произошла попытка авторизации.
    std::string method;   ///< Способ аутентификации (password, key, pam-module и т.п.).
    bool success = false; ///< Результат.

    AuthEvent() { src_type = SourceType::Auth; }

    virtual std::string GetStr() const override;
};

/**
 * @brief Событие работы с пользователями и группами.
 */
struct UsersEvent : MonitorEvent {
    std::string path;         ///< Файл-источник: /etc/passwd, /etc/shadow, /etc/group
    std::string name;         ///< Основная сущность события: username для passwd/shadow и groupname для group
    std::string field;        ///< Что именно изменилось: "record", "gecos", "home_directory", "shell", "password", "lock", "members.add", "members.remove"
    std::string old_value;    ///< Старое значение, если применимо
    std::string new_value;    ///< Новое значение, если применимо

    UsersEvent() { src_type = SourceType::Users; }

    virtual std::string GetStr() const override;
};

/**
 * @brief Категория аппаратного устройства.
 */
enum class HardwareType {
    Unknown,          ///< Неизвестный тип устройства.
    Processor,        ///< Процессор (subsystem: cpu, processor).
    Motherboard,      ///< Системная плата / DMI (subsystem: dmi).
    Memory,           ///< Модуль оперативной памяти (subsystem: memory).
    BlockDevice,      ///< Блочное устройство — HDD/SSD (subsystem: block).
    NetworkInterface, ///< Сетевой интерфейс (subsystem: net).
    Peripheral,       ///< Периферийное устройство — USB, input, HID, PCI.
};

/**
 * @brief Событие изменения аппаратного обеспечения.
 *
 * Создаётся источником HardwareSource при обнаружении, удалении или
 * изменении аппаратного устройства через подсистему udev.
 */
struct HardwareEvent : MonitorEvent {
    HardwareType hardware_type = HardwareType::Unknown; ///< Категория устройства.
    std::string subsystem;  ///< Подсистема udev (например, "block", "usb").
    std::string devtype;    ///< Тип устройства udev (например, "disk", "partition").
    std::string devpath;    ///< Путь в sysfs (/devices/...).
    std::string sysname;    ///< Имя устройства в ядре (например, "sda", "eth0").
    std::string devnode;    ///< Путь в /dev (может быть пустым для виртуальных устройств).

    HardwareEvent() { src_type = SourceType::Hardware; }

    virtual std::string GetStr() const override;
};

/**
 * @brief Событие изменения настроек системного ПО.
 */
struct SysSwSettingsEvent : MonitorEvent {
    std::string path;        ///< Путь к файлу, который изменился

    SysSwSettingsEvent() {
        src_type = SourceType::SysSwSettings;
        type = EventType::SysSwSettingsChange;
    }

    virtual std::string GetStr() const override;
};

/**
 * @brief Событие изменения заданий планировщика.
 */
struct SchedulerEvent : MonitorEvent {
    std::string path;        ///< Путь к файлу, который изменился

    SchedulerEvent() { src_type = SourceType::Scheduler; }

    virtual std::string GetStr() const override;
};

/**
 * @brief Событие изменения заданий автозапуска.
 */
struct AutostartEvent : MonitorEvent {
    std::string path;        ///< Путь к файлу, который изменился

    AutostartEvent() {
        src_type = SourceType::Autostart;
    }

    virtual std::string GetStr() const override;
};

/**
 * @brief Событие изменения программного обеспечения.
 */
struct SoftwareEvent : MonitorEvent {
    std::string name;          ///< Имя пакета, который изменился
    std::string version;       ///< Версия пакета, который изменился
    std::string old_name;      ///< Старое имя пакета, который изменился
    std::string old_version;   ///< Старая версия пакета, который изменился
    std::string new_name;      ///< Новое имя пакета, который изменился
    std::string new_version;   ///< Новая версия пакета, который изменился

    SoftwareEvent() { src_type = SourceType::Software; }

    virtual std::string GetStr() const override;
};

/**
 * @brief Событие запуска процесса в командной строке
 */
struct CmdProcessEvent : MonitorEvent {
    std::string exec_path;      ///< Путь к исполняемому файлу.
    std::string cmd_line;       ///< Полная команда запуска процесса с аргументами.

    CmdProcessEvent() {
        src_type = SourceType::CmdProcess;
        type = EventType::CmdProcessExecute;
    }

    virtual std::string GetStr() const override;
};

}  // namespace monitoring