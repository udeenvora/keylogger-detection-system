import tkinter as tk

root = tk.Tk()
root.title("GUI TEST")
root.geometry("300x200")

label = tk.Label(root, text="Tkinter is working", font=("Arial", 14))
label.pack(expand=True)

root.mainloop()
