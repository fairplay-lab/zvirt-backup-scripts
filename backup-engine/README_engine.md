# Резервное копирование zVirt Engine

Автоматизация выполняется **на ВМ Backup Server (Debian 12)**. 
Скрипт подключается к гипервизору по SSH, запускает установленную там утилиту `engine-backup`, 
проверяет архив на гипервизоре и забирает его в `/backup/engine/`. 
Никакой пользовательский скрипт или таймер на гипервизоре не нужен.

## Установка

Разместите файлы рядом:

```text
/root/backup-script/
├── backup.py             # существующая автоматизация копий ВМ
├── config.ini            # её конфигурация
├── engine_backup.py      # автоматизация Engine
└── engine_config.ini     # отдельная конфигурация Engine
```

```bash
install -m 700 engine_backup.py /root/backup-script/engine_backup.py
install -m 600 engine_config.ini /root/backup-script/engine_config.ini
mkdir -p /backup/engine
chmod 700 /backup/engine
```

Проверьте настройки в `engine_config.ini`, в частности адрес хоста, SSH-ключ и каталог. 
Для отправки сообщения об ошибке в Engine требуется работающий SDK в окружении `/opt/ovirt-backup-venv` 
и пароль в конфигурации `/root/.config/ovirt.conf`; если уведомления не нужны, поставьте `enabled = false` в секции `[events]`.

Требуются настроенные разрешения `sudoers` для пользователя `enginebackup` на **ровно** следующие команды (без произвольных аргументов):

```bash
sudo -n /usr/bin/engine-backup --mode=backup --scope=all --file=/var/lib/ovirt-engine-backup/engine-auto.backup --log=/var/log/ovirt-engine-backup/engine-auto.log
sudo -n /usr/bin/engine-backup --mode=verify --file=/var/lib/ovirt-engine-backup/engine-auto.backup --log=/var/log/ovirt-engine-backup/engine-auto-verify.log
sudo -n /usr/bin/cat /var/lib/ovirt-engine-backup/engine-auto.backup
```

Сценарий не требует `sudo rm` и **не удаляет архив с гипервизора**. 
Файл `engine-auto.backup` перезаписывается очередным успешным запуском.

## Использование

```bash
# Справка
/opt/ovirt-backup-venv/bin/python /root/backup-script/engine_backup.py --help

# Предварительная проверка без запуска engine-backup, скачивания и удаления
/opt/ovirt-backup-venv/bin/python /root/backup-script/engine_backup.py --dry-run

# Реальный бэкап Engine
/opt/ovirt-backup-venv/bin/python /root/backup-script/engine_backup.py

# Только удаление старых архивов
/opt/ovirt-backup-venv/bin/python /root/backup-script/engine_backup.py --rotate-only

# Проверка предполагаемой ротации
/opt/ovirt-backup-venv/bin/python /root/backup-script/engine_backup.py --rotate-only --dry-run

# Другая конфигурация
/opt/ovirt-backup-venv/bin/python /root/backup-script/engine_backup.py --config /root/backup-script/engine_config.ini
```

Флаги: `--config` задаёт путь к INI; 
`--dry-run` печатает план, не изменяя архивы и не подключаясь по SSH; 
`--rotate-only` запускает только локальную ротацию; 
`--help` выводит справку.

## Структура хранения

```text
/backup/engine/
├── engine_2026-11-10_04-00-00.backup
├── engine_2026-11-11_04-00-00.backup
└── ...
```

Резервные копии Engine — **всегда полные**, без инкрементов. 
Архивы с датой в имени старше 30 × 24 часов удаляются **только после успешного получения и проверки нового архива**. 
Сохраняется как минимум один архив (`minimum_archives = 1`). 
Посторонние файлы и архивы с другими именами скрипт не удаляет. 

Проверки: успешный код завершения и `Done.` для удалённых `backup` и `verify`; 
скачивание по SSH с проверкой статуса; 
ненулевой размер и полное чтение gzip с проверкой CRC; 
атомарная публикация через временный файл; 
защита от параллельных запусков (`flock`); 
проверка, что `/backup` смонтирован. 

При ошибке скрипт возвращает код `1`, пишет сообщение в журнал и пытается создать событие `ERROR` через API Engine. 
Неудача отправки уведомления не скрывает основную ошибку.

**Важно:** gzip-проверка локального файла и `engine-backup --mode=verify` на гипервизоре не заменяют тестового восстановления. 
Сам гипервизор использует системный диск, поэтому копии в `/backup/engine` находятся на HDD, но остаются в том же физическом сервере.

## Ежедневный запуск в 04:00

На **Backup Server** создайте `/etc/systemd/system/zvirt-engine-backup.service`:

```ini
[Unit]
Description=Backup zVirt Engine to HDD
RequiresMountsFor=/backup
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=root
ExecStart=/opt/ovirt-backup-venv/bin/python /root/backup-script/engine_backup.py
TimeoutStartSec=15min
StandardOutput=journal
StandardError=journal
```

Создайте `/etc/systemd/system/zvirt-engine-backup.timer`:

```ini
[Unit]
Description=Daily zVirt Engine backup at 04:00

[Timer]
OnCalendar=*-*-* 04:00:00
Persistent=true
Unit=zvirt-engine-backup.service

[Install]
WantedBy=timers.target
```

Активируйте:

```bash
systemctl daemon-reload
systemctl enable --now zvirt-engine-backup.timer
systemctl list-timers --all | grep zvirt-engine-backup
journalctl -u zvirt-engine-backup.service -n 100 --no-pager
```

Время `04:00` задаётся по локальному времени Debian. 
При `Persistent=true` пропущенный запуск будет выполнен после следующего включения ВМ. 

## Безопасность

Архив Engine содержит чувствительные конфигурационные данные и секреты. 
Держите директорию `/backup/engine` с правами `700`, файлы с `600`, SSH-ключ — только на Backup Server. 
Доступ `enginebackup` к чтению архива фактически даёт доступ к секретам Engine. 
