import struct

class Utils:
    @staticmethod
    def encode_domain(data, pointer = 0):
        next_pointer = pointer
        jumped = False
        name = []
        while data[pointer] != 0:
            current_length = data[pointer]
            if current_length == 192:  # прыжок
                pointer = data[pointer + 1]
                if not jumped:
                    next_pointer += 1
                jumped = True
            else:
                pointer += 1
                name.append(data[pointer:pointer + current_length].decode("ascii", errors="replace"))
                pointer += current_length
                if not jumped:
                    next_pointer = pointer
        return '.'.join(name), next_pointer + 1

    @staticmethod
    def decode_domain(name: str):
        parts = name.strip('.').split('.')
        result = b''
        for part in parts:
            if len(part) > 63:
                raise ValueError("Label too long")
            result += struct.pack('B', len(part)) + part.encode('ascii')
        result += b'\x00'
        return result

    @staticmethod
    def encode_ip(data, pointer=0):
        return (f"{int(data[pointer])}"
                f".{int(data[pointer + 1])}"
                f".{int(data[pointer + 2])}"
                f".{int(data[pointer + 3])}")

    @staticmethod
    def decode_ip(ip_str: str):
        ip_split = list(map(int, ip_str.split('.')))
        return struct.pack("!BBBB", ip_split[0], ip_split[1], ip_split[2], ip_split[3])

    @staticmethod
    def print_bytes(data):
        print(' '.join(map('{:x}'.format, data)).upper())

