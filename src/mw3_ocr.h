#pragma once

#include <QImage>
#include <QString>

namespace mw3ocr {
struct Result {
    QString text;
    QString error;
};
// Only user-selected crops. No game window or process access.
Result readColumn(QImage crop);
Result readAreas(const QImage& image, const QList<QRect>& areas, bool boost = false);
bool selfTest(QString* failure);
}
