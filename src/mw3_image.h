#pragma once
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileInfo>
#include <QImageReader>
#include <QLabel>
#include <QMouseEvent>
#include <QPainter>
#include <QPushButton>
#include <QScreen>
#include <QVBoxLayout>
#include <functional>

namespace mw3image {
inline QImage load(const QString& path, QString* error) {
    error->clear();
    const QFileInfo file(path);
    if (!file.isFile() || file.size() <= 0 || file.size() > 32 * 1024 * 1024) {
        *error = QStringLiteral("Escolha uma imagem PNG, JPG ou BMP de até 32 MiB.");
        return {};
    }
    QImageReader reader(path);
    reader.setDecideFormatFromContent(true);
    const auto format = reader.format().toLower();
    const auto size = reader.size();
    if ((format != "png" && format != "jpeg" && format != "bmp") ||
        size.width() < 12 || size.height() < 8 || size.width() > 8192 ||
        size.height() > 4320 || qint64(size.width()) * size.height() > 20000000) {
        *error = QStringLiteral("Imagem inválida. Use PNG, JPG ou BMP de até 20 megapixels.");
        return {};
    }
    QImage image = reader.read();
    if (image.isNull()) *error = reader.errorString();
    image.setDevicePixelRatio(1.0);
    return image;
}

// Store rectangles in original pixels. Rounding outwards preserves the edges of glyphs.
inline QRect toPixels(const QRect& selection, QSize preview, QSize image) {
    if (preview.isEmpty() || image.isEmpty()) return {};
    const auto area = selection.normalized().intersected(QRect(QPoint(), preview));
    if (area.isEmpty()) return {};
    const qreal sx = qreal(image.width()) / preview.width();
    const qreal sy = qreal(image.height()) / preview.height();
    return QRectF(area.x()*sx, area.y()*sy, area.width()*sx, area.height()*sy)
        .toAlignedRect().intersected(QRect(QPoint(), image));
}

struct Selection {
    QSize imageSize;
    QList<QRect> columns;
};

class Preview final : public QWidget {
public:
    QImage image;
    QList<QRect> columns;
    std::function<void()> changed;
    explicit Preview(const QImage& original, QWidget* parent) : QWidget(parent), image(original) {
        setCursor(Qt::CrossCursor);
        const auto bounds = parent->screen()->availableGeometry().size();
        const auto limit = QSize(qMax(240, bounds.width()-110), qMax(100, bounds.height()-250));
        setFixedSize(image.size().boundedTo(image.size().scaled(limit, Qt::KeepAspectRatio)));
    }
private:
    QPoint start;
    QRect pending;
    bool dragging = false;
    void mousePressEvent(QMouseEvent* event) override {
        if (event->button() != Qt::LeftButton) return;
        start = event->position().toPoint();
        dragging = true;
        pending = {};
    }
    void mouseMoveEvent(QMouseEvent* event) override {
        if (!dragging) return;
        pending = toPixels(QRect(start, event->position().toPoint()), size(), image.size());
        update();
    }
    void mouseReleaseEvent(QMouseEvent* event) override {
        if (!dragging || event->button() != Qt::LeftButton) return;
        dragging = false;
        const auto area = toPixels(QRect(start, event->position().toPoint()), size(), image.size());
        pending = {};
        if (area.width() >= 12 && area.height() >= 8) {
            if (columns.size() >= 2 || (!columns.isEmpty() && columns.first().intersects(area)))
                columns.clear();
            columns.append(area);
        }
        changed();
        update();
    }
    void paintEvent(QPaintEvent*) override {
        QPainter p(this);
        p.setRenderHint(QPainter::SmoothPixmapTransform);
        p.drawImage(rect(), image);
        p.scale(qreal(width()) / image.width(), qreal(height()) / image.height());
        QPen border(QColor(53, 240, 193), 2);
        border.setCosmetic(true);
        p.setPen(border);
        p.setBrush(QColor(53, 240, 193, 35));
        for (const auto& area : columns) p.drawRect(area);
        if (!pending.isEmpty()) p.drawRect(pending);
    }
};

inline QList<QRect> select(QWidget* owner, const QImage& image, const Selection& previous) {
    QDialog dialog(owner);
    dialog.setWindowTitle(QStringLiteral("MW3 | Selecionar nomes do placar"));
    auto* layout = new QVBoxLayout(&dialog);
    auto* help = new QLabel(QStringLiteral("Arraste sobre os nomes de cada equipe, sem pontos ou ícones. Se a imagem já for um recorte, use a imagem inteira."), &dialog);
    help->setWordWrap(true);
    help->setMinimumWidth(340);
    layout->addWidget(help);
    auto* view = new Preview(image, &dialog);
    if (image.size() == previous.imageSize) view->columns = previous.columns;
    layout->addWidget(view, 0, Qt::AlignCenter);
    auto* buttons = new QDialogButtonBox(&dialog);
    auto* clear = buttons->addButton(QStringLiteral("Limpar áreas"), QDialogButtonBox::ResetRole);
    auto* read = buttons->addButton(QStringLiteral("Ler"), QDialogButtonBox::AcceptRole);
    buttons->addButton(QStringLiteral("Cancelar"), QDialogButtonBox::RejectRole);
    layout->addWidget(buttons);
    view->changed = [view, clear, read, &image] {
        const auto areas = view->columns.isEmpty() ? QList<QRect>{image.rect()} : view->columns;
        clear->setEnabled(!view->columns.isEmpty());
        bool valid = true;
        for (const auto& area : areas)
            valid = valid && area.width() <= 2048 && area.height() <= 4096;
        read->setEnabled(valid);
        read->setText(!valid ? QStringLiteral("Reduza a área") : view->columns.isEmpty()
            ? QStringLiteral("Ler imagem inteira") : QStringLiteral("Ler áreas (%1)").arg(areas.size()));
    };
    view->changed();
    QObject::connect(clear, &QPushButton::clicked, view, [view] {
        view->columns.clear();
        view->changed();
        view->update();
    });
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted) return {};
    return view->columns.isEmpty() ? QList<QRect>{image.rect()} : view->columns;
}
}
