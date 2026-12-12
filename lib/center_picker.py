"""Owned file chooser for the desktop plugin. No shell or untrusted parameters."""
import json
import os
import sys
import tkinter as tk
from tkinter import filedialog

questions = sys.argv[1:] == ["questions"]
if not questions and sys.argv[1:] != ["evidence"]:
    raise SystemExit(2)
title = "dsh-forensics · " + ("导入题目" if questions else "选择本机检材")
root = tk.Tk()
try:
    root.title(title)
    root.resizable(False, False)
    root.geometry("375x78+%d+%d" % ((root.winfo_screenwidth() - 375) // 2,
                                    (root.winfo_screenheight() - 78) // 2))
    root.configure(bg="white")
    tk.Label(root, text="文件由本机读取。取消可返回dsh-forensics。", fg="#22416a",
             bg="white", font=("Microsoft YaHei UI", 10)).pack(expand=True)
    root.attributes("-topmost", True)
    root.update()
    if questions:
        name = filedialog.askopenfilename(
            parent=root, title=title, filetypes=[("题单", "*.docx *.xlsx *.txt *.csv *.tsv *.md *.json *.pdf")])
        paths = [name] if name else []
    else:
        paths = filedialog.askopenfilenames(
            parent=root, title=title, filetypes=[
                ("所有文件", "*.*"), ("磁盘镜像", "*.E01 *.Ex01 *.dd *.001 *.img *.vmdk *.vhd *.vhdx"),
                ("流量和内存", "*.pcap *.pcapng *.cap *.mem *.vmem *.raw *.dmp"),
                ("归档与数据库", "*.tar *.zip *.apk *.ipa *.sqlite *.db")])
    print(json.dumps([os.path.normpath(p) for p in paths], ensure_ascii=True))
finally:
    root.destroy()