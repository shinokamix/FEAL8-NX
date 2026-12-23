# FEAL8.NX • 09-311
Шамсутдинова Даяна, Абдуллин Наиль

Учебный проект. Для реальных секретов непригоден. Python 3.10+ без сторонних пакетов.
Распакуйте архив, откройте терминал в папке с файлами и выполните:

    python feal_family_demo.py
    python test_files.py
    python feal_family_demo.py keygen key.bin
    python feal_family_demo.py enc key.bin README.md demo.feal
    python feal_family_demo.py dec key.bin demo.feal copy.md
    python feal_family_demo.py hash README.md
    python feal_family_demo.py hash copy.md

В Windows вместо python можно вызвать py. Имена с пробелами заключайте в кавычки.
Новые файлы создаются без перезаписи. При повторном запуске выберите другие имена.
Не публикуйте key.bin. Сохраните его отдельно, без него данные не восстановить.
Команда hash выводит неключевую сумму Дэвиса — Мейера. Для проверки файла при dec используется HMAC.
Формат demo.feal: IV (8 байт), FEAL-32X-CBC с PKCS#7, HMAC-DM (8 байт).
Две половины key.bin по 16 байт отвечают за шифрование и HMAC соответственно.
Файлы целиком загружаются в память. Тесты работают во временной папке.
В выводе demo P означает изменение текста, K — ключа. В test_files.py столбцы обозначают имя, исходный и зашифрованный размеры, две контрольные суммы, время шифрования и расшифрования в мс.
Три ожидаемых значения взяты из слайда 16, пример FEAL-32X сверен с NTT.
https://info.isl.ntt.co.jp/crypt/eng/archive/dl/feal/call-3e.pdf
