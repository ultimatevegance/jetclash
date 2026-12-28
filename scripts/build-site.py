"""Render the checked-in Pages tree. No dependencies or network access."""
from html import escape
from pathlib import Path
import re
from string import Template

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
SRC = ROOT / "website"
BASE = "https://ultimatevegance.github.io/jetclash/"
REPO = "https://github.com/ultimatevegance/jetclash"
# Published release version advertised on the static website.
VERSION = "v1.0.4"
# Only installer names carry the tag. Source, checksum and signature names are stable.
INSTALLERS = (
    "macos-arm64.dmg", "macos-arm64.zip", "macos-x86_64.dmg", "macos-x86_64.zip",
    "windows-x86_64.zip", "linux-x86_64.zip", "linux-amd64.deb",
)


def release_panels(text):
    for suffix in INSTALLERS:
        text = text.replace(f"$release/JetClash-{suffix}", f"$release/JetClash-$version-{suffix}")
    return text.replace(
        "SHA256SUMS.txt ↗</a>",
        'SHA256SUMS.txt ↗</a><br><a href="$release/SHA256SUMS.txt.sig" dir="ltr">'
        'SHA256SUMS.txt.sig ↗ (Ed25519)</a>'
    ).replace("<p>$signing</p>", "<p>$signing $mac_setup</p><p>$updates</p>")


# Release-only installation and update guidance, omitted from development previews.
GUIDANCE = {
    "en": (
        "Verify the source and SHA-256 before installing at /Applications/JetClash.app. For TUN on macOS 13+, approve the service separately. Turn off TUN and quit before replacing the app, then repair the service and approve it again.",
        "Upgrade to v1.0.4 manually. Eligible Linux ZIP and macOS app installations with write access then support one-click updates; Windows verifies and saves the ZIP for manual installation. Updates never install automatically.",
    ),
    "zh-CN": (
        "核对来源和 SHA-256 后，将应用放到 /Applications/JetClash.app。macOS 13 及以上版本的 TUN 服务需单独授权。替换应用前请关闭 TUN 并退出应用，之后修复服务并重新授权。",
        "请先手动升级到 v1.0.4。此后，符合条件且有写入权限的 Linux ZIP 解压版和 macOS 应用支持一键更新，Windows 会校验并保存 ZIP 供手动安装。更新不会自动安装。",
    ),
    "zh-TW": (
        "核對來源和 SHA-256 後，將應用程式放到 /Applications/JetClash.app。macOS 13 以上的 TUN 服務需另外授權。替換前請關閉 TUN 並結束應用程式，之後修復服務並重新授權。",
        "請先手動升級至 v1.0.4。之後，符合條件且有寫入權限的 Linux ZIP 解壓版和 macOS 應用程式支援一鍵更新，Windows 會驗證並儲存 ZIP 供手動安裝。更新不會自動安裝。",
    ),
    "ja": (
        "配布元と SHA-256 を確認し、/Applications/JetClash.app に配置してください。macOS 13 以降では TUN サービスに別途承認が必要です。置き換える前に TUN をオフにしてアプリを終了し、置き換えた後にサービスを修復して再承認してください。",
        "まず手動で v1.0.4 に更新してください。以降は書き込み可能な対象の Linux ZIP 展開版と macOS アプリでワンクリック更新が使えます（Windows は ZIP を検証して保存し、手動で更新します）。更新は自動ではインストールされません。",
    ),
    "ko": (
        "출처와 SHA-256을 확인한 뒤 /Applications/JetClash.app 경로에 설치하세요. macOS 13 이상에서는 TUN 서비스를 별도로 승인해야 합니다. 앱을 교체하기 전에 TUN을 끄고 앱을 종료한 다음, 교체 후 서비스를 복구하고 다시 승인하세요.",
        "먼저 v1.0.4로 수동 업데이트하세요. 이후 쓰기 권한이 있고 조건을 충족하는 Linux ZIP 압축 해제 버전과 macOS 앱은 클릭 한 번으로 업데이트할 수 있으며, Windows에서는 검증된 ZIP을 저장해 수동으로 설치합니다. 업데이트는 자동으로 설치되지 않습니다.",
    ),
    "de": (
        "Prüfe Quelle und SHA-256 und installiere die App unter /Applications/JetClash.app. Ab macOS 13 benötigt der TUN-Dienst eine eigene Freigabe. Deaktiviere TUN und beende die App vor dem Austausch. Repariere danach den Dienst und gib ihn erneut frei.",
        "Aktualisiere zuerst manuell auf v1.0.4. Danach sind bei geeigneten Linux-ZIP-Installationen und macOS-Apps mit Schreibzugriff Updates per Klick möglich; unter Windows wird das geprüfte ZIP zur manuellen Installation gespeichert. Updates werden nie automatisch installiert.",
    ),
    "es": (
        "Verifica el origen y SHA-256 antes de instalar en /Applications/JetClash.app. En macOS 13 o posterior, autoriza el servicio TUN por separado. Desactiva TUN y cierra la aplicación antes de sustituirla. Después, repara el servicio y vuelve a autorizarlo.",
        "Actualiza manualmente a v1.0.4. A partir de ahí, las instalaciones compatibles de Linux en ZIP y las aplicaciones de macOS con permiso de escritura admiten actualizaciones con un clic; en Windows se verifica y guarda el ZIP para instalarlo manualmente. Nunca se instalan automáticamente.",
    ),
    "ru": (
        "Проверьте источник и SHA-256 и установите приложение в /Applications/JetClash.app. В macOS 13 и новее службе TUN нужно отдельное разрешение. Перед заменой отключите TUN и закройте приложение, затем восстановите службу и снова предоставьте разрешение.",
        "Сначала обновитесь до v1.0.4 вручную. Затем для совместимых установок Linux из ZIP и приложений macOS с правом записи доступно обновление в один клик, а в Windows проверенный ZIP сохраняется для ручной установки. Обновления никогда не устанавливаются автоматически.",
    ),
    "id": (
        "Periksa sumber dan SHA-256 sebelum memasang di /Applications/JetClash.app. Di macOS 13 ke atas, izinkan layanan TUN secara terpisah. Matikan TUN dan tutup aplikasi sebelum menggantinya, lalu perbaiki layanan dan beri izin lagi.",
        "Perbarui ke v1.0.4 secara manual terlebih dahulu. Setelah itu, instalasi ZIP Linux dan aplikasi macOS yang memenuhi syarat dengan akses tulis mendukung pembaruan satu klik; di Windows, ZIP diverifikasi dan disimpan untuk dipasang manual. Pembaruan tidak pernah dipasang otomatis.",
    ),
    "tr": (
        "Kaynağı ve SHA-256 değerini doğrulayıp uygulamayı /Applications/JetClash.app konumuna kurun. macOS 13 ve üzeri sürümlerde TUN hizmetini ayrıca onaylayın. Uygulamayı değiştirmeden önce TUN’u kapatıp uygulamadan çıkın, ardından hizmeti onarıp yeniden onaylayın.",
        "Önce v1.0.4 sürümüne elle yükseltin. Ardından yazma izni olan uygun Linux ZIP kurulumları ve macOS uygulamaları tek tıkla güncellenebilir; Windows’ta ZIP doğrulanıp elle kurulum için kaydedilir. Güncellemeler hiçbir zaman otomatik yüklenmez.",
    ),
    "ar": (
        "تحقّق من المصدر وقيمة SHA-256 قبل التثبيت في /Applications/JetClash.app. في macOS 13 أو أحدث، وافق على خدمة TUN بشكل منفصل. أوقف TUN وأغلق التطبيق قبل استبداله، ثم أصلح الخدمة ووافق عليها مجددًا.",
        "حدّث يدويًا إلى v1.0.4 أولًا. بعدها تدعم نسخ ZIP على Linux وتطبيقات macOS المؤهلة ذات صلاحية الكتابة التحديث بنقرة واحدة، بينما يتحقق Windows من ملف ZIP ويحفظه للتثبيت اليدوي. لا تُثبّت التحديثات تلقائيًا أبدًا.",
    ),
    "fa": (
        "پیش از نصب در /Applications/JetClash.app منبع و مقدار SHA-256 را بررسی کنید. در macOS 13 و بالاتر سرویس TUN را جداگانه تأیید کنید. پیش از جایگزینی برنامه، TUN را خاموش کنید و از برنامه خارج شوید، سپس سرویس را تعمیر و دوباره تأیید کنید.",
        "ابتدا دستی به v1.0.4 ارتقا دهید. پس از آن نسخه‌های ZIP لینوکس و برنامه‌های macOS واجد شرایط با مجوز نوشتن از به‌روزرسانی با یک کلیک پشتیبانی می‌کنند و در Windows فایل ZIP بررسی و برای نصب دستی ذخیره می‌شود. به‌روزرسانی‌ها هرگز خودکار نصب نمی‌شوند.",
    ),
    "tt": (
        "Чыганакны һәм SHA-256 суммасын тикшереп, кушымтаны /Applications/JetClash.app юлына урнаштырыгыз. macOS 13 һәм яңарак версияләрдә TUN хезмәтенә аерым рөхсәт бирегез. Кушымтаны алыштырганчы TUN режимын сүндерегез һәм кушымтадан чыгыгыз, аннары хезмәтне төзәтеп, кабат рөхсәт бирегез.",
        "Башта v1.0.4 версиясенә кулдан яңартыгыз. Аннары язу хокукы булган яраклы Linux ZIP урнаштыруларын һәм macOS кушымталарын бер басуда яңартып була, ә Windows’та тикшерелгән ZIP кулдан урнаштыру өчен саклана. Яңартулар беркайчан да автоматик урнаштырылмый.",
    ),
}


KEYS = """language theme system light dark features download help title intro mac other
home profiles proxies connections impact zoom close
traffic cap_traffic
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
            fields, announcement=announcement, actions=actions, availability=availability)


if __name__ == "__main__":
    for path, html in pages():
        path.parent.mkdir(exist_ok=True)
        path.write_text(html, encoding="utf8")
