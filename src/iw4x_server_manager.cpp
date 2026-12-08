#include "iw4x_server_manager.h"

#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>

Iw4xServerManager::Iw4xServerManager(QObject* parent)
    : QObject(parent), m_process(this), m_forceStopTimer(this) {
    m_process.setProcessChannelMode(QProcess::SeparateChannels);
    m_forceStopTimer.setSingleShot(true);
    m_forceStopTimer.setInterval(5000);

    connect(&m_process, &QProcess::readyReadStandardOutput,
            this, &Iw4xServerManager::collectStdout);
    connect(&m_process, &QProcess::readyReadStandardError,
            this, &Iw4xServerManager::collectStderr);
    connect(&m_process, &QProcess::started, this, [this] {
        emit logMessage(QStringLiteral("[IW4x] Processo dedicado iniciado."));
        emit serverStarted();
    });
    connect(&m_process,
            qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [this](int exitCode, QProcess::ExitStatus status) {
                m_forceStopTimer.stop();
                emit logMessage(QStringLiteral("[IW4x] Processo encerrado (código %1).")
                                    .arg(exitCode));
                emit serverFinished(exitCode, status);
            });
    connect(&m_process, &QProcess::errorOccurred, this,
            [this](QProcess::ProcessError error) {
                Q_UNUSED(error);
                const QString message = m_process.errorString();
                emit logMessage(QStringLiteral("[IW4x] Erro: %1").arg(message));
                emit serverError(message);
            });
    connect(&m_forceStopTimer, &QTimer::timeout, this, [this] {
        if (m_process.state() != QProcess::NotRunning) {
            emit logMessage(QStringLiteral(
                "[IW4x] O processo não encerrou após o pedido normal; finalizando."));
            m_process.kill();
        }
    });
}

Iw4xServerManager::~Iw4xServerManager() {
    m_forceStopTimer.stop();
    if (m_process.state() != QProcess::NotRunning) {
        m_process.terminate();
        if (!m_process.waitForFinished(3000)) {
            m_process.kill();
            m_process.waitForFinished(2000);
        }
    }
}

bool Iw4xServerManager::validate(const LaunchOptions& options, QString* error) {
    const auto fail = [error](const QString& message) {
        if (error)
            *error = message;
        return false;
    };

    const QFileInfo rootInfo(options.serverDirectory);
    if (!rootInfo.exists() || !rootInfo.isDir())
        return fail(QStringLiteral("A pasta do servidor IW4x não existe."));

    const QFileInfo exeInfo(options.executablePath);
    if (!exeInfo.exists() || !exeInfo.isFile())
        return fail(QStringLiteral("Não foi encontrado o executável iw4x.exe."));
    if (exeInfo.fileName().compare(QStringLiteral("iw4x.exe"),
                                   Qt::CaseInsensitive) != 0)
        return fail(QStringLiteral("O executável selecionado deve ser iw4x.exe."));

    const QString root = QDir(options.serverDirectory).absolutePath();
    const QString exeParent = QDir(exeInfo.absolutePath()).absolutePath();
    if (QDir::cleanPath(root).compare(QDir::cleanPath(exeParent),
                                      Qt::CaseInsensitive) != 0)
        return fail(QStringLiteral(
            "O iw4x.exe deve estar na pasta do servidor selecionada."));

    if (options.gamePort == 0)
        return fail(QStringLiteral("A porta UDP/TCP deve estar entre 1 e 65535."));

    static const QRegularExpression safeConfig(
        QStringLiteral("^[A-Za-z0-9_.-]+\\.cfg$"));
    if (!safeConfig.match(options.serverConfigFile).hasMatch())
        return fail(QStringLiteral(
            "Nome de configuração inválido. Use apenas letras, números, ponto, hífen e sublinhado."));

    if (options.modFolder.contains(QLatin1Char('"')) ||
        options.modFolder.contains(QLatin1Char('\n')) ||
        options.modFolder.contains(QLatin1Char('\r')))
        return fail(QStringLiteral("O nome da pasta do mod contém caracteres inválidos."));

    const QFileInfo configInfo(QDir(root).filePath(
        QStringLiteral("userraw/%1").arg(options.serverConfigFile)));
    if (!configInfo.exists() || !configInfo.isFile())
        return fail(QStringLiteral(
            "O arquivo userraw/%1 não existe. Crie ou copie a configuração do servidor antes de iniciar.")
                        .arg(options.serverConfigFile));

    return true;
}

bool Iw4xServerManager::start(const LaunchOptions& options, QString* error) {
    if (m_process.state() != QProcess::NotRunning) {
        if (error)
            *error = QStringLiteral("Já existe um servidor IW4x iniciado por este gerenciador.");
        return false;
    }

    QString validationError;
    if (!validate(options, &validationError)) {
        if (error)
            *error = validationError;
        emit serverError(validationError);
        return false;
    }

    const QString root = QDir(options.serverDirectory).absolutePath();
    QStringList arguments{
        QStringLiteral("-dedicated"),
        QStringLiteral("+set"), QStringLiteral("fs_game"), options.modFolder,
        QStringLiteral("+set"), QStringLiteral("sv_lanonly"),
        options.lanOnly ? QStringLiteral("1") : QStringLiteral("0"),
        QStringLiteral("+set"), QStringLiteral("net_port"),
        QString::number(options.gamePort),
        QStringLiteral("+exec"), options.serverConfigFile,
        QStringLiteral("+set"), QStringLiteral("logfile"),
        options.enableLogFile ? QStringLiteral("1") : QStringLiteral("0"),
        QStringLiteral("+set"), QStringLiteral("party_enable"), QStringLiteral("0")
    };
    if (options.rotateMapsOnStart)
        arguments.append(QStringLiteral("+map_rotate"));

    m_process.setWorkingDirectory(root);
    m_process.setProgram(QFileInfo(options.executablePath).absoluteFilePath());
    m_process.setArguments(arguments);

    emit logMessage(QStringLiteral("[IW4x] Iniciando servidor dedicado na porta %1 (%2).")
                        .arg(options.gamePort)
                        .arg(options.lanOnly ? QStringLiteral("LAN") : QStringLiteral("público")));
    m_process.start();
    if (!m_process.waitForStarted(5000)) {
        const QString message = m_process.errorString();
        if (error)
            *error = message;
        emit serverError(message);
        return false;
    }
    return true;
}

void Iw4xServerManager::stop() {
    if (m_process.state() == QProcess::NotRunning)
        return;

    emit logMessage(QStringLiteral("[IW4x] Solicitando encerramento normal do servidor."));
    m_process.terminate();
    m_forceStopTimer.start();
}

bool Iw4xServerManager::isRunning() const {
    return m_process.state() != QProcess::NotRunning;
}

QProcess::ProcessState Iw4xServerManager::state() const {
    return m_process.state();
}

void Iw4xServerManager::collectStdout() {
    const QByteArray output = m_process.readAllStandardOutput();
    if (!output.isEmpty())
        emit logMessage(QString::fromLocal8Bit(output).trimmed());
}

void Iw4xServerManager::collectStderr() {
    const QByteArray output = m_process.readAllStandardError();
    if (!output.isEmpty())
        emit logMessage(QStringLiteral("[stderr] %1")
                            .arg(QString::fromLocal8Bit(output).trimmed()));
}
