#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "mw3_ocr.h"
#include "mw3_image.h"
#include "mw3_contrast.h"
#include "mw3_list.h"
#include <QTemporaryDir>
#include <QTimer>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QPainter>
#include <memory>

namespace mw3ocr {
namespace {
struct Library {
    HMODULE module;
    DWORD error;
    explicit Library(const QString& path) {
        const auto native = QDir::toNativeSeparators(path).toStdWString();
        module = LoadLibraryExW(native.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
            LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
        error = module ? ERROR_SUCCESS : GetLastError();
    }
    Library(const Library&) = delete;
    Library& operator=(const Library&) = delete;
    ~Library() { if (module) FreeLibrary(module); }
    template<class T> T symbol(const char* name) const {
        return reinterpret_cast<T>(GetProcAddress(module, name));
    }
};

QImage prepare(QImage input) {
    input.setDevicePixelRatio(1.0);
    // Scale small letters, keep aspect ratio and leave a clear margin for OCR.
    const int factor = qMin(3, 4096 / qMax(input.width(), input.height()));
    QImage gray = input.convertToFormat(QImage::Format_Grayscale8);
    if (factor > 1) gray = gray.scaled(gray.size() * factor, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    quint64 sum = 0;
    for (int y = 0; y < gray.height(); ++y) {
        const auto* row = gray.constScanLine(y);
        for (int x = 0; x < gray.width(); ++x) sum += row[x];
    }
    if (sum < quint64(gray.width()) * gray.height() * 128) gray.invertPixels();
    QImage padded(gray.width()+32, gray.height()+32, QImage::Format_Grayscale8);
    padded.fill(255);
    QPainter writer(&padded);
    writer.drawImage(16, 16, gray);
    writer.end();
    return padded;
}
}

Result readColumn(QImage crop) {
    if (crop.isNull() || crop.width() < 12 || crop.height() < 8 ||
        crop.width() > 2048 || crop.height() > 4096 || crop.sizeInBytes() > 40*1024*1024)
        return {{}, QStringLiteral("Use Win+Shift+S e recorte apenas os nomes do placar, sem ícones ou pontos. Depois repita a leitura.")};

    const QDir dir(QCoreApplication::applicationDirPath() + QStringLiteral("/ocr"));
    QFile model(dir.filePath(QStringLiteral("eng.traineddata")));
    if (!model.open(QIODevice::ReadOnly) || model.size() != 4113088)
        return {{}, QStringLiteral("Modelo de leitura ausente. Extraia a pasta ocr do ZIP ao lado do aplicativo.")};
    const auto bytes = model.readAll();
    if (QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex() !=
        "7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2")
        return {{}, QStringLiteral("O arquivo de reconhecimento está danificado. Extraia novamente o ZIP.")};

    // Use native, absolute paths and keep Leptonica loaded for the engine lifetime.
    const Library lept(dir.absoluteFilePath(QStringLiteral("leptonica-1.82.0.dll")));
    if (!lept.module)
        return {{}, QStringLiteral("Leptonica indisponível (Windows %1). Confira a pasta ocr e o Visual C++ x64.").arg(lept.error)};
    const Library tess(dir.absoluteFilePath(QStringLiteral("tesseract50.dll")));
    if (!tess.module)
        return {{}, QStringLiteral("Tesseract indisponível (Windows %1). Confira a pasta ocr e o Visual C++ x64.").arg(tess.error)};
    // The packaged native binary exposes Init3, not the newer in-memory Init5.
    struct Api;
    using Init = int(*)(Api*, const char*, const char*);
    const auto create = tess.symbol<Api*(*)()>("TessBaseAPICreate");
    const auto release = tess.symbol<void(*)(Api*)>("TessBaseAPIDelete");
    const auto init = tess.symbol<Init>("TessBaseAPIInit3");
    const auto layout = tess.symbol<void(*)(Api*, int)>("TessBaseAPISetPageSegMode");
    const auto setImage = tess.symbol<void(*)(Api*,const unsigned char*,int,int,int,int)>("TessBaseAPISetImage");
    const auto getText = tess.symbol<char*(*)(Api*)>("TessBaseAPIGetUTF8Text");
    const auto freeText = tess.symbol<void(*)(const char*)>("TessDeleteText");
    if (!create || !release || !init || !layout || !setImage || !getText || !freeText)
        return {{}, QStringLiteral("A biblioteca OCR não corresponde à versão do pacote.")};
    const std::unique_ptr<Api, void(*)(Api*)> engine(create(), release);
    const auto dataDir = QDir::toNativeSeparators(dir.absolutePath()).toLocal8Bit();
    if (!engine || init(engine.get(), dataDir.constData(), "eng") != 0)
        return {{}, QStringLiteral("Falha ao iniciar o OCR. Extraia o ZIP em um caminho simples, sem caracteres especiais.")};
    const auto frame = prepare(std::move(crop));
    layout(engine.get(), 6);  // PSM_SINGLE_BLOCK
    setImage(engine.get(), frame.constBits(), frame.width(), frame.height(), 1, int(frame.bytesPerLine()));
    const std::unique_ptr<char, void(*)(const char*)> utf8(getText(engine.get()), freeText);
    const auto text = utf8 ? QString::fromUtf8(utf8.get()).trimmed() : QString();
    if (text.isEmpty() || text.size() > 8192)
        return {{}, QStringLiteral("Não consegui isolar os nomes. Recorte só a coluna de apelidos e tente novamente.")};
    return {text, {}};
}

Result readAreas(const QImage& image, const QList<QRect>& areas, bool boost) {
    if (areas.isEmpty() || areas.size() > 2)
        return {{}, QStringLiteral("Selecione uma ou duas áreas do placar.")};
    QStringList blocks;
    for (const auto& area : areas) {
        if (area.isEmpty() || !image.rect().contains(area))
            return {{}, QStringLiteral("Área fora dos limites da imagem.")};
        auto crop = image.copy(area);
        if (boost && crop.width() <= 2048 && crop.height() <= 4096) {
            const auto gray = crop.convertToFormat(QImage::Format_Grayscale8);
            QImage enhanced(gray.size(), QImage::Format_Grayscale8);
            if (enhanced.isNull()) return {{}, QStringLiteral("Memória insuficiente para o recorte.")};
            mw3image::enhance(gray.constBits(), int(gray.bytesPerLine()), enhanced.bits(),
                int(enhanced.bytesPerLine()), gray.width(), gray.height());
            crop = std::move(enhanced);
        }
        const auto result = readColumn(crop);
        if (!result.error.isEmpty())
            return {{}, QStringLiteral("Área %1. ").arg(blocks.size()+1) + result.error};
        blocks.append(result.text);
    }
    return {blocks.join(QLatin1Char('\n')), {}};
}

bool selfTest(QString* failure) {
    if (readColumn(QImage()).error.isEmpty()) {
        *failure = QStringLiteral("OCR accepted empty input");
        return false;
    }
    for (const bool dark : {false, true}) {
        QImage sample(320, 122, QImage::Format_RGB32);
        sample.fill(dark ? Qt::black : Qt::white);
        QPainter p(&sample);
        QFont font(QStringLiteral("Arial"));
        font.setPixelSize(36);
        p.setFont(font);
        p.setPen(dark ? Qt::white : Qt::black);
        p.drawText(16, 47, QStringLiteral("ALPHA"));
        p.drawText(16, 99, QStringLiteral("BRAVO"));
        p.end();
        const auto result = readColumn(sample);
        if (!result.error.isEmpty() || result.text != QStringLiteral("ALPHA\nBRAVO")) {
            *failure = QStringLiteral("OCR synthetic column: ") + result.error + result.text;
            return false;
        }
    }
    QTemporaryDir folder;
    if (!folder.isValid()) { *failure = folder.errorString(); return false; }
    QString error;
    QImage board(1000, 500, QImage::Format_RGB32);
    board.fill(Qt::black);
    QPainter p(&board);
    QFont font(QStringLiteral("Arial"));
    font.setPixelSize(36);
    p.setFont(font);
    p.setPen(Qt::white);
    QStringList expected;
    QList<QRect> columns;
    for (int team = 0; team < 2; ++team) {
        columns << mw3image::toPixels(QRect(10 + team*250, 20, 160, 170), QSize(500,250), board.size());
        for (int i = 0; i < 6; ++i) {
            const QString name = (i + team) % 2 ? QStringLiteral("BRAVO") : QStringLiteral("ALPHA");
            expected << name;
            p.drawText(36 + team*500, 87 + i*52, name);
            p.drawText(380 + team*500, 87 + i*52, QStringLiteral("450"));
        }
    }
    p.end();
    // Exercise real widget mouse events at half resolution, without opening a game.
    QWidget parent;
    mw3image::Preview preview(board, &parent);
    preview.setFixedSize(500, 250);
    int releases = 0;
    preview.changed = [&releases] { ++releases; };
    const auto drag = [&preview](const QPointF& start, const QPointF& end) {
        QMouseEvent down(QEvent::MouseButtonPress, start, start, Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
        QMouseEvent move(QEvent::MouseMove, end, end, Qt::NoButton, Qt::LeftButton, Qt::NoModifier);
        QMouseEvent up(QEvent::MouseButtonRelease, end, end, Qt::LeftButton, Qt::NoButton, Qt::NoModifier);
        QCoreApplication::sendEvent(&preview, &down);
        QCoreApplication::sendEvent(&preview, &move);
        QCoreApplication::sendEvent(&preview, &up);
    };
    drag(QPointF(10,20), QPointF(169,189));
    drag(QPointF(260,20), QPointF(419,189));
    if (releases != 2 || preview.columns != columns) {
        *failure = QStringLiteral("MW3 mouse selection lost or scaled a team incorrectly");
        return false;
    }
    if (columns.first() != QRect(20,40,320,340) ||
        readAreas(board, {QRect(-1,0,20,20)}).error.isEmpty() ||
        readAreas(board, {}).error.isEmpty()) {
        *failure = QStringLiteral("Invalid crop or preview coordinates");
        return false;
    }
    // Drive the modal review without keyboard input, clipboard access, or a game.
    QString revised = QStringLiteral("ALPHA");
    bool updated = false;
    QTimer::singleShot(0, &parent, [&] {
        auto* dialog = parent.findChild<QDialog*>();
        if (!dialog) return;
        auto* editor = dialog->findChild<QPlainTextEdit*>();
        if (editor) {
            editor->setPlainText(QStringLiteral("ALPHA\nBRAVO"));
            for (auto* label : dialog->findChildren<QLabel*>())
                if (label->text().startsWith(QStringLiteral("2 nomes"))) updated = true;
        }
        dialog->accept();
    });
    if (!mw3image::review(&parent, board, columns, &revised) || !updated ||
        revised != QStringLiteral("ALPHA\nBRAVO")) {
        *failure = QStringLiteral("MW3 visual review failed to apply corrections or count");
        return false;
    }
    for (const auto& ext : {QStringLiteral("png"), QStringLiteral("jpg"), QStringLiteral("bmp")}) {
        const auto path = folder.filePath(QStringLiteral("score board.") + ext);
        if (!board.save(path, nullptr, 95)) {
            *failure = QStringLiteral("Missing image writer: ") + ext;
            return false;
        }
        auto loaded = mw3image::load(path, &error);
        if (!error.isEmpty() || loaded.size() != board.size()) {
            *failure = QStringLiteral("Scoreboard image load: ") + ext + error;
            return false;
        }
        loaded.setDevicePixelRatio(2.0);
        if (ext == QStringLiteral("png")) {
            const auto boosted = readAreas(loaded, columns, true);
            if (!boosted.error.isEmpty() || mw3list::fromScoreboard(boosted.text, &error) != expected) {
                *failure = QStringLiteral("Contrast regression: ") + boosted.error + boosted.text;
                return false;
            }
        }
        const auto result = readAreas(loaded, columns);
        if (!result.error.isEmpty() || mw3list::fromScoreboard(result.text, &error) != expected || !error.isEmpty()) {
            *failure = QStringLiteral("12-name scoreboard: ") + ext + result.error + error + result.text;
            return false;
        }
    }
    return true;
}
} // namespace mw3ocr
