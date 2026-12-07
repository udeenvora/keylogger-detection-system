import ctypes
import time

user32 = ctypes.windll.user32

while True:
    user32.GetAsyncKeyState(0x41)
    time.sleep(0.1)
