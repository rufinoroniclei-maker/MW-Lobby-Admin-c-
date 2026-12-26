#pragma once

#include <QImage>
#include <QString>

namespace mw3ocr {
struct Result {
    QString text;
    QString error;
};
// Explicitly selected clipboard crop only. Never reads a game window or process.
Result readColumn(QImage crop);
bool selfTest(QString* failure);
}
