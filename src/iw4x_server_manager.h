#pragma once

#include <QObject>
#include <QProcess>
#include <QString>
#include <QStringList>
#include <QTimer>

class Iw4xServerManager final : public QObject {
    Q_OBJECT

public:
    struct LaunchOptions {
        QString serverDirectory;
        QString executablePath;       // Must point to the locally installed iw4x.exe.
        QString serverConfigFile = QStringLiteral("server.cfg");
        QString modFolder;
        quint16 gamePort = 28960;
        bool lanOnly = true;
        bool enableLogFile = true;
        bool rotateMapsOnStart = true;
    };

    explicit Iw4xServerManager(QObject* parent = nullptr);
    ~Iw4xServerManager() override;

    bool start(const LaunchOptions& options, QString* error = nullptr);
    void stop();
    [[nodiscard]] bool isRunning() const;
    [[nodiscard]] QProcess::ProcessState state() const;

signals:
    void logMessage(const QString& message);
    void serverStarted();
    void serverFinished(int exitCode, QProcess::ExitStatus status);
    void serverError(const QString& message);

private:
    static bool validate(const LaunchOptions& options, QString* error);
    void collectStdout();
    void collectStderr();

    QProcess m_process;
    QTimer m_forceStopTimer;
};
