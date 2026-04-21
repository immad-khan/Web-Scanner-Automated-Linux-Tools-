import os

def create_dir(directory):
    if not os.path.exists(directory):
        os.makedirs(directory)

def write_file(path, data):
    try:
        with open(path, 'w', encoding='utf-8') as f:
            f.write(data)
    except Exception as e:
        print(f"Error writing to {path}: {str(e)}")
