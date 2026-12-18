// Journey 0.197.0, C++17, Qt 6 Core. Run against src/store.cpp.
// Uses only synthetic records and temporary directories.
#include "store.h"
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QTemporaryDir>
#include <algorithm>
#include <array>
#include <iostream>
#include <stdexcept>

void check(bool ok) {
    if (!ok) throw std::runtime_error("unexpected Store result");
}

void permutations() {
    const QJsonObject base{{"id", "n"}, {"createdAt", 1}, {"updatedAt", 10}, {"text", "A"}};
    auto b = base, c = base, deletion = base;
    b["text"] = "B";
    c["text"] = "C";
    c["updatedAt"] = 9;
    deletion.remove("text");
    deletion["deleted"] = true;
    deletion["updatedAt"] = 11;
    const std::array<QJsonObject, 4> versions{base, b, c, deletion};
    for (int n : {3, 4}) {
        std::array<int, 4> order{0, 1, 2, 3};
        int runs = 0;
        do {
            Store s;
            for (int i = 0; i < n; ++i) s.merge("notes", versions[order[i]]);
            check(s.everything("notes").size() == 1);
            check(s.everything("notes").first().toObject() == versions[n == 3 ? 1 : 3]);
            check(s.isDeleted("notes", "n") == (n == 4));
            for (int i = 0; i < n; ++i) check(!s.merge("notes", versions[order[i]]));
            ++runs;
        } while (std::next_permutation(order.begin(), order.begin() + n));
        std::cout << n << " versions: " << runs << " orders OK\n";
    }
}

// One untimed warm-up, then the median of 11 batch averages in microseconds.
template<class F> double measure(int batch, F run) {
    run();
    std::array<double, 11> samples;
    for (auto &sample : samples) {
        QElapsedTimer clock;
        clock.start();
        for (int i = 0; i < batch; ++i) run();
        sample = clock.nsecsElapsed() / (1000. * batch);
    }
    std::sort(samples.begin(), samples.end());
    return samples[5];
}

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    permutations();
    std::cout << "records bytes cached_all_us refresh_us load_us save_us\n";
    for (int n : {100, 1000, 10000}) {
        QTemporaryDir tmp;
        check(tmp.isValid());
        Store writer(tmp.path(), "a");
        for (int i = 0; i < n; ++i)
            writer.put("notes", {{"id", QString::number(i)}, {"text", QString(64, 'x')}});
        check(writer.save());
        Store reader(tmp.path(), "a");
        reader.load();
        const auto cached = measure(1000, [&]{ check(reader.all("notes").size() == n); });
        const auto refresh = measure(10, [&]{ check(!reader.refresh()); });
        const auto load = measure(1, [&]{
            Store fresh(tmp.path(), "a");
            fresh.load();
            check(!fresh.get("notes", "0").isEmpty());
        });
        const auto save = measure(1, [&]{ check(writer.save()); });
        std::cout << n << ' ' << QFileInfo(writer.deviceFile()).size() << ' '
                  << cached << ' ' << refresh << ' ' << load << ' ' << save << '\n';
    }
}
