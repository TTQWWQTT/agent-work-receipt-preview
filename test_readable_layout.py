import json
import tkinter as tk
from tkinter import ttk,font
import desktop_native as app

def check(dpi):
    root=tk.Tk()
    root.withdraw()
    root.tk.call('tk','scaling',dpi/72)
    ui=app.Window(root)
    style=ttk.Style(root)
    table_font=font.Font(root=root,font=app.TABLE_FONT)
    body_font=font.Font(root=root,font=app.FONT)
    root.update_idletasks()
    columns=[ui.tree.column(str(i)) for i in range(4)]
    assert app.FONT[1]==12 and app.TABLE_FONT[1]==13
    assert all(c['width']>=c['minwidth'] for c in columns),columns
    assert columns[0]['minwidth']>=table_font.measure('23:59:59')+18
    assert columns[1]['minwidth']>=table_font.measure('寫入（ETW）')+18
    assert columns[3]['minwidth']>=table_font.measure('powershell.exe · PID 1234567')+18
    assert columns[3]['minwidth']>=table_font.measure('powershell.exe (PID 1234567)')+10
    assert int(style.lookup('Receipt.Treeview','rowheight'))>=table_font.metrics('linespace')+12
    assert ui.tree.cget('xscrollcommand')
    assert ui.view_report.master.pack_info()['side']=='bottom'
    assert ui.start.winfo_reqwidth()+ui.browse.winfo_reqwidth()+ui.stop.winfo_reqwidth()+162+40 < 1040
    out=dict(dpi=dpi,body_pixels=body_font.metrics('linespace'),table_pixels=table_font.metrics('linespace'),row_height=int(style.lookup('Receipt.Treeview','rowheight')),program_min_pixels=columns[3]['minwidth'])
    for pending in root.tk.splitlist(root.tk.call('after','info')):
        root.after_cancel(pending)
    root.destroy()
    return out

if __name__=='__main__':
    print(json.dumps([check(dpi) for dpi in (96,120,144,192)]))


def test_geometry_scales_with_windows_dpi():
    root=tk.Tk()
    root.withdraw()
    try:
        for dpi in (96, 120, 144, 192):
            root.tk.call('tk','scaling',dpi/72)
            app.size_window(root,1320,850,1040,720)
            ratio=max(1.0,float(root.tk.call('tk','scaling'))*0.75)
            limits=(root.winfo_screenwidth()-round(70*ratio),root.winfo_screenheight()-round(115*ratio))
            assert root.minsize()==tuple(min(cap,round(size*ratio)) for cap,size in zip(limits,(1040,720)))
    finally:
        root.destroy()

class GeometryRegression(__import__('unittest').TestCase):
    def test_ordinary_window_uses_dpi_aware_minimum(self):
        test_geometry_scales_with_windows_dpi()
