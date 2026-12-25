"""Exercise the local, static research publication using the runner's Chrome."""
from pathlib import Path
import shutil
from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By

def main():
    page = Path("research/resilience/v0.1.0/index.html").resolve().as_uri()
    opt = webdriver.ChromeOptions()
    opt.binary_location = shutil.which("google-chrome")
    opt.add_argument("--headless=new")
    with webdriver.Chrome(service=Service(executable_path=shutil.which("chromedriver")), options=opt) as browser:
        browser.get(page)
        for width in (320, 360, 390, 412, 1024):
            browser.execute_cdp_cmd("Emulation.setDeviceMetricsOverride",
                {"width":width, "height":844, "deviceScaleFactor":1, "mobile":width<500})
            assert browser.current_url == page
            cards = browser.find_elements(By.TAG_NAME, "article")
            assert len(cards) == 7
            for card in cards:
                detail = card.find_element(By.TAG_NAME, "details")
                if not detail.get_attribute("open"):
                    detail.find_element(By.TAG_NAME, "summary").click()
                assert detail.get_attribute("open") and "US-" in detail.text
            size = browser.execute_script("return document.documentElement.scrollWidth")
            if size > width:
                raise ValueError(f"Index content is {size} px at {width} px")
            print(f"INDEX_LAYOUT {width} ok, seven citations expanded")

if __name__ == "__main__":
    main()
