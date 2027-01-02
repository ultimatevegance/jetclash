"""Render the checked-in Pages tree. No dependencies or network access."""
from html import escape
from pathlib import Path
import re
from runpy import run_path
from string import Template

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
SRC = ROOT / "website"
BASE = "https://ultimatevegance.github.io/jetclash/"
REPO = "https://github.com/ultimatevegance/jetclash"
# Published release version advertised on the static website.
VERSION = "v1.0.7"
# v1.0.7 and earlier published only Windows ZIPs. Do not advertise a CI preview.
WINDOWS_SETUP = bool(VERSION and tuple(map(int, VERSION[1:].split("."))) > (1, 0, 7))
# Only installer names carry the tag. Source, checksum and signature names are stable.
INSTALLERS = (
    "macos-arm64.dmg", "macos-arm64.zip", "macos-x86_64.dmg", "macos-x86_64.zip",
    "windows-x86_64.zip", "linux-x86_64.zip", "linux-amd64.deb",
) + (("windows-x86_64-setup.exe",) if WINDOWS_SETUP else ())


def release_panels(text):
    text = text.replace("$setup_link", (
        '<a aria-label="Windows x86_64 Setup EXE" href="$windows/JetClash-windows-x86_64-setup.exe">EXE</a>'
        if WINDOWS_SETUP else ""))
    text = text.replace("$setup_checks", (
        '\n      <p dir="ltr"><strong>Windows EXE</strong><br>'
        '<a aria-label="Windows EXE SHA256SUMS.txt" href="$windows/SHA256SUMS.txt">SHA256SUMS.txt ↗</a><br>'
        '<a aria-label="Windows EXE SHA256SUMS.txt.sig (Ed25519)" href="$windows/SHA256SUMS.txt.sig">'
        'SHA256SUMS.txt.sig ↗ (Ed25519)</a></p>' if WINDOWS_SETUP else ""))
    for suffix in INSTALLERS:
        text = text.replace(f"/JetClash-{suffix}", f"/JetClash-$version-{suffix}")
    return text


def stats_panels(languages):
    if not VERSION:
        return dict.fromkeys(languages, "")
    data = run_path(str(ROOT / "scripts/downloads-site.py"))
    updated, versions = data["read_snapshot"]()
    platforms = data["PLATFORMS"]
    all_counts = {key: sum(v[key] for v in versions.values()) for key in platforms}
    current = versions.get(VERSION, {})
    total = sum(all_counts.values())
    rows = []
    for os_name, value in all_counts.items():
        portion = value / total * 100 if total else 0
        rows.append(f'<div><dt dir="ltr">{os_name}</dt><dd data-all="{value}" '
                    f'data-latest="{current.get(os_name, "")}">'
                    f'<span class="stats-track" aria-hidden="true"><span style="width:{portion:.2f}%"></span></span>'
                    f'<bdi>{value}</bdi><small>{portion:.1f}%</small></dd></div>')
    template = Template((SRC / "stats.html").read_text(encoding="utf8").rstrip())
    panels = {}
    for line in (SRC / "stats.txt").read_text(encoding="utf8").splitlines():
        code, title, all_versions, label, note = line.split("|")
        if code in panels or not all((title, all_versions, label, note)):
            raise ValueError(f"Check download statistics translation for {code}")
        panels[code] = template.substitute(
            stats_title=escape(title), stats_all=escape(all_versions), stats_updated=escape(label),
            stats_note=escape(note), repo=REPO, version=VERSION, rows="\n          ".join(rows),
            total=total, latest=sum(current.values()) if current else "",
            timestamp=updated.strftime("%Y-%m-%dT%H:%MZ"), date=updated.strftime("%Y-%m-%d %H:%M"))
    if panels.keys() != languages.keys():
        raise ValueError("Missing or unexpected download statistics translations")
    return panels


# Release-only installation and update guidance, omitted from development previews.
GUIDANCE = {
    "en": (
        "Verify the source and SHA-256 before installing at /Applications/JetClash.app. For TUN on macOS 13+, approve the service separately. Turn off TUN and quit before manually replacing the app, then repair the service and approve it again.",
        "New installations check for updates at launch. Starting with v1.0.6, eligible macOS and Linux ZIP installations with write access can update in the app and restore the previous connection state. Windows saves the verified ZIP for manual installation. If you use v1.0.3 or earlier, install manually once. Updates never install automatically.",
    ),
    "zh-CN": (
        "核对来源和 SHA-256 后，将应用放到 /Applications/JetClash.app。macOS 13 及以上版本的 TUN 服务需单独授权。手动替换应用前请关闭 TUN 并退出应用，之后修复服务并重新授权。",
        "新安装默认在启动时检查更新。从 v1.0.6 发起应用内更新时，符合条件且有写入权限的 macOS 应用和 Linux ZIP 解压版可在重启后恢复原连接状态。Windows 会校验并保存 ZIP 供手动安装。v1.0.3 及更早版本需先手动升级一次。更新不会自动安装。",
    ),
    "zh-TW": (
        "核對來源和 SHA-256 後，將應用程式放到 /Applications/JetClash.app。macOS 13 以上的 TUN 服務需另外授權。手動替換前請關閉 TUN 並結束應用程式，之後修復服務並重新授權。",
        "新安裝預設在啟動時檢查更新。從 v1.0.6 發起應用程式內更新時，符合條件且可寫入的 macOS 應用程式和 Linux ZIP 解壓版可在重新啟動後恢復原有連線狀態。Windows 會驗證並儲存 ZIP 供手動安裝。v1.0.3 及更早版本需先手動升級一次。更新不會自動安裝。",
    ),
    "ja": (
        "配布元と SHA-256 を確認し、/Applications/JetClash.app に配置してください。macOS 13 以降では TUN サービスに別途承認が必要です。手動で置き換える前に TUN をオフにしてアプリを終了し、置き換えた後にサービスを修復して再承認してください。",
        "新規インストールでは起動時に更新を確認します。v1.0.6 以降の対応する書き込み可能な macOS アプリと Linux ZIP 展開版では、アプリ内更新の後に接続状態を復元します。Windows では検証済み ZIP を手動でインストールします。v1.0.3 以前からは一度手動で更新してください。自動インストールは行いません。",
    ),
    "ko": (
        "출처와 SHA-256을 확인한 뒤 /Applications/JetClash.app 경로에 설치하세요. macOS 13 이상에서는 TUN 서비스를 별도로 승인해야 합니다. 앱을 수동으로 교체하기 전에 TUN을 끄고 앱을 종료한 다음, 교체 후 서비스를 복구하고 다시 승인하세요.",
        "새로 설치하면 시작할 때 업데이트를 확인합니다. v1.0.6부터 쓰기 권한이 있는 지원 대상 macOS 앱과 Linux ZIP 압축 해제 버전은 앱 내 업데이트 후 이전 연결 상태를 복원합니다. Windows에서는 검증된 ZIP을 수동으로 설치합니다. v1.0.3 이하는 한 번 수동으로 업데이트하세요. 자동으로 설치되지 않습니다.",
    ),
    "de": (
        "Prüfe Quelle und SHA-256 und installiere die App unter /Applications/JetClash.app. Ab macOS 13 benötigt der TUN-Dienst eine eigene Freigabe. Deaktiviere TUN und beende die App vor dem manuellen Austausch. Repariere danach den Dienst und gib ihn erneut frei.",
        "Neue Installationen suchen beim Start nach Updates. Ab v1.0.6 stellen kompatible macOS-Apps und Linux-ZIP-Installationen mit Schreibzugriff nach einem In-App-Update den Verbindungszustand wieder her. Unter Windows installierst du das geprüfte ZIP manuell. Bei v1.0.3 oder älter ist das erste Update manuell. Updates werden nie automatisch installiert.",
    ),
    "es": (
        "Verifica el origen y SHA-256 antes de instalar en /Applications/JetClash.app. En macOS 13 o posterior, autoriza el servicio TUN por separado. Desactiva TUN y cierra la aplicación antes de sustituirla manualmente. Después, repara el servicio y vuelve a autorizarlo.",
        "Las instalaciones nuevas buscan actualizaciones al iniciar. Desde v1.0.6, las instalaciones compatibles de macOS y Linux ZIP con permiso de escritura recuperan el estado de conexión tras actualizar desde la aplicación. En Windows instala el ZIP verificado a mano. Desde v1.0.3 o anterior, actualiza manualmente una vez. No hay instalación automática.",
    ),
    "ru": (
        "Проверьте источник и SHA-256 и установите приложение в /Applications/JetClash.app. В macOS 13 и новее службе TUN нужно отдельное разрешение. Перед ручной заменой отключите TUN и закройте приложение, затем восстановите службу и снова предоставьте разрешение.",
        "После первой установки обновления проверяются при запуске. Начиная с v1.0.6, совместимые версии macOS и Linux из ZIP с правом записи восстанавливают состояние подключения после обновления из приложения. В Windows установите проверенный ZIP вручную. С v1.0.3 и более ранних версий обновитесь вручную один раз. Автоматической установки нет.",
    ),
    "id": (
        "Periksa sumber dan SHA-256 sebelum memasang di /Applications/JetClash.app. Di macOS 13 ke atas, izinkan layanan TUN secara terpisah. Matikan TUN dan tutup aplikasi sebelum menggantinya secara manual, lalu perbaiki layanan dan beri izin lagi.",
        "Instalasi baru memeriksa pembaruan saat aplikasi dibuka. Mulai v1.0.6, aplikasi macOS dan instalasi ZIP Linux yang kompatibel dengan akses tulis dapat memulihkan status koneksi setelah pembaruan dari aplikasi. Pada Windows, pasang ZIP yang terverifikasi secara manual. Dari v1.0.3 atau lebih lama, perbarui secara manual sekali. Pembaruan tidak dipasang otomatis.",
    ),
    "tr": (
        "Kaynağı ve SHA-256 değerini doğrulayıp uygulamayı /Applications/JetClash.app konumuna kurun. macOS 13 ve üzeri sürümlerde TUN hizmetini ayrıca onaylayın. Uygulamayı elle değiştirmeden önce TUN’u kapatıp uygulamadan çıkın, ardından hizmeti onarıp yeniden onaylayın.",
        "Yeni kurulumlar açılışta güncellemeleri denetler. v1.0.6 ile birlikte yazma izni olan uyumlu macOS ve Linux ZIP kurulumları uygulama içi güncelleme sonrası bağlantı durumunu geri yükler. Windows’ta doğrulanan ZIP dosyasını elle kurun. v1.0.3 veya daha eski sürümlerde bir kez elle güncelleyin. Güncellemeler otomatik yüklenmez.",
    ),
    "ar": (
        "تحقّق من المصدر وقيمة SHA-256 قبل التثبيت في /Applications/JetClash.app. في macOS 13 أو أحدث، وافق على خدمة TUN بشكل منفصل. أوقف TUN وأغلق التطبيق قبل استبداله يدويًا، ثم أصلح الخدمة ووافق عليها مجددًا.",
        "تتحقق التثبيتات الجديدة من التحديثات عند التشغيل. بدءًا من v1.0.6، تستعيد تطبيقات macOS ونسخ ZIP على Linux المتوافقة ذات إذن الكتابة حالة الاتصال بعد التحديث من داخل التطبيق. على Windows ثبّت ملف ZIP المتحقق منه يدويًا. من v1.0.3 أو أقدم، حدّث يدويًا مرة واحدة. لا تُثبّت التحديثات تلقائيًا.",
    ),
    "fa": (
        "پیش از نصب در /Applications/JetClash.app منبع و مقدار SHA-256 را بررسی کنید. در macOS 13 و بالاتر سرویس TUN را جداگانه تأیید کنید. پیش از جایگزینی دستی برنامه، TUN را خاموش کنید و از برنامه خارج شوید، سپس سرویس را تعمیر و دوباره تأیید کنید.",
        "نصب‌های جدید هنگام راه‌اندازی به‌روزرسانی را بررسی می‌کنند. از v1.0.6 به بعد، برنامه‌های سازگار macOS و نسخه‌های ZIP لینوکس با مجوز نوشتن پس از به‌روزرسانی درون برنامه وضعیت اتصال را بازیابی می‌کنند. در Windows فایل ZIP تأییدشده را دستی نصب کنید. از v1.0.3 یا قدیمی‌تر یک بار دستی به‌روز کنید. نصب خودکار انجام نمی‌شود.",
    ),
    "tt": (
        "Чыганакны һәм SHA-256 суммасын тикшереп, кушымтаны /Applications/JetClash.app юлына урнаштырыгыз. macOS 13 һәм яңарак версияләрдә TUN хезмәтенә аерым рөхсәт бирегез. Кушымтаны кулдан алыштырганчы TUN режимын сүндерегез һәм кушымтадан чыгыгыз, аннары хезмәтне төзәтеп, кабат рөхсәт бирегез.",
        "Яңа урнаштырылган кушымта ачылганда яңартуларны тикшерә. v1.0.6 версиясеннән башлап язу хокукы булган яраклы macOS кушымталары һәм Linux ZIP җыелмалары кушымта аша яңартканнан соң тоташу халәтен торгыза. Windows системасында тикшерелгән ZIP архивын кулдан урнаштырыгыз. v1.0.3 яки искерәк версиядән бер тапкыр кулдан яңартыгыз. Яңартулар автоматик урнаштырылмый.",
    ),
}


KEYS = """language theme system light dark features download help title intro mac other
home profiles proxies connections impact zoom close
traffic cap_traffic ai cap_ai media cap_media
cap_home cap_profiles cap_proxies cap_connections cap_impact
stack_platforms stack_locales features_heading features_intro
f1_title f1_body f2_title f2_body f3_title f3_body f4_title f4_body f5_title f5_body f6_title f6_body
scenario before after guide packages requirements signing
windows_runtime linux_runtime
start setup service supply difference controls profile choices privacy local""".split()


def pages():
    languages = {}
    for block in (SRC / "copy.txt").read_text(encoding="utf8").strip().split("\n\n"):
        header, *lines = block.splitlines()
        code, name = header.split(" ", 1)
        words = [word.strip() for line in lines for word in line.split("|")]
        if len(words) != len(KEYS) or not all(words) or code in languages:
            raise ValueError(f"Check translation for {code}: expected {len(KEYS)}, got {len(words)}")
        languages[code] = (name, dict(zip(KEYS, map(escape, words))))

    status = {}
    for line in (SRC / "status.txt").read_text(encoding="utf8").splitlines():
        code, badge, source, heading, notice = line.split("|")
        if code in status or not all([badge, source, heading, notice]):
            raise ValueError(f"Check release status translation for {code}")
        status[code] = dict(badge=escape(badge), source=escape(source),
                            heading=escape(heading), notice=escape(notice))
    if status.keys() != languages.keys():
        raise ValueError("Missing or unexpected release status languages")
    if VERSION is not None and not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", VERSION):
        raise ValueError("Invalid release version")
    stats = stats_panels(languages)
    links = "\n".join(f'<link rel="alternate" hreflang="{code}" href="{BASE}{code}/">'
                      for code in languages)
    template = Template((SRC / "page.html").read_text(encoding="utf8"))
    mode = "release" if VERSION else "preview"
    text = (SRC / f"{mode}.html").read_text(encoding="utf8")
    panels = (release_panels(text) if VERSION else text).strip().split("\n\n")
    if len(panels) != 3:
        raise ValueError("Expected a badge, actions and an availability section")
    for folder in ["", *languages]:
        lang = folder or "en"
        prefix = "../" if folder else "./"
        options = "".join(
            f'<option lang="{code}" dir="auto" value="{code}"{" selected" if code == lang else ""}>{name}</option>'
            for code, (name, _) in languages.items())
        fallback = " ".join(
            f'<a lang="{code}" dir="auto" href="{prefix}{code}/">{name}</a>'
            for code, (name, _) in languages.items())
        fields = dict(
            languages[lang][1], **status[lang], lang=lang, dir="rtl" if lang in ("ar", "fa") else "ltr",
            prefix=prefix, canonical=f"{BASE}{lang}/", base=BASE, repo=REPO, version=VERSION or "",
            release=f"{REPO}/releases/download/{VERSION}" if VERSION else "",
            intel=f"{REPO}/releases/download/{VERSION}-intel" if VERSION else "",
            windows=f"{REPO}/releases/download/{VERSION}-windows" if WINDOWS_SETUP else "",
            mode=mode, ref=VERSION or "main", links=links, options=options, fallback=fallback,
            shot="zh" if lang.startswith("zh") else "en")
        if VERSION:
            setup, updates = map(escape, GUIDANCE[lang])
            fields["mac_setup"] = setup.replace("/Applications/JetClash.app", '<bdi dir="ltr">/Applications/JetClash.app</bdi>')
            fields["updates"] = updates
        else:
            fields["download"] = fields["heading"]
        announcement, actions, availability = (Template(p).substitute(fields) for p in panels)
        yield SITE / folder / "index.html", template.substitute(
            fields, announcement=announcement, actions=actions, availability=availability, stats=stats[lang])


if __name__ == "__main__":
    for path, html in pages():
        path.parent.mkdir(exist_ok=True)
        path.write_text(html, encoding="utf8")
