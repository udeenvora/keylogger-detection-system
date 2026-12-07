"""
Main entry point for Keylogger Detection System
Launches the GUI application
"""

import sys
import os

# Make sure we're in the right directory
os.chdir(os.path.dirname(os.path.abspath(__file__)))

# Import and run GUI
try:
    from gui_app import main
    
    if __name__ == '__main__':
        print("Starting Keylogger Detection System GUI...")
        main()

except ImportError as e:
    print(f"Error: Could not import GUI module")
    print(f"Details: {e}")
    print("\nMake sure gui_app.py exists in the same directory")
    sys.exit(1)

except Exception as e:
    print(f"Error starting application: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)