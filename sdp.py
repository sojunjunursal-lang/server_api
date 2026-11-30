from enum import Enum
import struct
from typing import Dict, List, Any, Union, Tuple


class SdpDataType(Enum):
    INTEGER_POSITIVE = 0
    INTEGER_NEGATIVE = 1
    FLOAT = 2
    DOUBLE = 3
    STRING = 4
    LIST = 5
    DICT = 6
    STRUCT_BEGIN = 7
    STRUCT_END = 8


class SdpException(Exception):
    def __init__(self, message):
        self.message = message
        super().__init__(self.message)


class SdpStruct(dict):
    """
    SdpStruct is a dictionary-like class that can be serialized to and from binary format.
    It maintains the binary representation in self.data.
    """
    def __init__(self, data=None):
        super().__init__()
        self.data = b''
        self.offset = 0
        
        if isinstance(data, bytes):
            # Initialize from binary data
            self.data = data
            self.offset = 0
            self._unpack_from_binary()
        elif data is not None:
            # Initialize from dictionary
            super().update(data)
            self._pack_to_binary()
    
    def _pack_to_binary(self):
        """Pack the dictionary data into binary format"""
        self.data = bytes([SdpDataType.STRUCT_BEGIN.value << 4])
        for tag, value in sorted(self.items()):
            self._pack(tag, value)
        self.data += bytes([SdpDataType.STRUCT_END.value << 4])
    
    def _unpack_from_binary(self):
        """Unpack binary data into dictionary"""
        if not self.data:
            return
            
        # Skip the STRUCT_BEGIN header if present
        if self.data[0] >> 4 == SdpDataType.STRUCT_BEGIN.value:
            self.offset = 1
            
            # Read until STRUCT_END or end of data
            while self.offset < len(self.data):
                tag, value = self._unpack()
                if isinstance(value, SdpDataType) and value == SdpDataType.STRUCT_END:
                    break
                self[tag] = value
    
    def _write_number(self, value: int) -> bytes:
        """Write a number in variable-length format"""
        result = bytearray()
        while value >= 0x80:
            result.append((value & 0x7F) | 0x80)
            value >>= 7
        result.append(value & 0x7F)
        return bytes(result)
    
    def _read_number(self) -> int:
        """Read a number in variable-length format"""
        n = 1
        val = self.data[self.offset] & 0x7F
        while self.data[self.offset + n - 1] >= 0x80:
            val |= (self.data[self.offset + n] & 0x7F) << (7 * n)
            n += 1
        
        self.offset += n
        return val
    
    def _pack_header(self, tag: int, data_type: SdpDataType) -> None:
        """Pack a header with tag and data type"""
        if tag < 15:
            self.data += bytes([(data_type.value << 4) | tag])
        else:
            self.data += bytes([(data_type.value << 4) | 15])
            self.data += self._write_number(tag)
    
    def _pack(self, tag: int, value: Any) -> None:
        """Pack a value with its tag"""
        if isinstance(value, bool):
            self._pack_header(tag, SdpDataType.INTEGER_POSITIVE)
            self.data += self._write_number(1 if value else 0)
        elif isinstance(value, int):
            if value < 0:
                self._pack_header(tag, SdpDataType.INTEGER_NEGATIVE)
                self.data += self._write_number(-value)
            else:
                self._pack_header(tag, SdpDataType.INTEGER_POSITIVE)
                self.data += self._write_number(value)
        elif isinstance(value, float):
            # Pack as double for simplicity
            self._pack_header(tag, SdpDataType.DOUBLE)
            packed = struct.pack("<d", value)
            self.data += self._write_number(len(packed))
            self.data += packed
        elif isinstance(value, str) or isinstance(value, bytes):
            self._pack_header(tag, SdpDataType.STRING)
            encoded = value.encode('utf-8') if isinstance(value, str) else value
            self.data += self._write_number(len(encoded))
            self.data += encoded
        elif isinstance(value, list):
            self._pack_header(tag, SdpDataType.LIST)
            self.data += self._write_number(len(value))
            for item in value:
                self._pack(0, item)  # Tag 0 for list items
        elif isinstance(value, dict):
            if isinstance(value, SdpStruct):
                # Pack as struct
                self._pack_header(tag, SdpDataType.STRUCT_BEGIN)
                for k, v in sorted(value.items()):
                    self._pack(k, v)
                self.data += bytes([SdpDataType.STRUCT_END.value << 4])
            else:
                # Pack as map
                self._pack_header(tag, SdpDataType.DICT)
                self.data += self._write_number(len(value))
                for k, v in sorted(value.items()):
                    self._pack(0, k)  # Tag 0 for keys
                    self._pack(0, v)  # Tag 0 for values
        else:
            raise SdpException(f"Unsupported type: {type(value)}")
    
    def _unpack(self) -> Tuple[int, Any]:
        """Unpack a value and its tag from binary data"""
        try:
            if self.offset >= len(self.data):
                return 0, None
                
            # Read header
            header = self.data[self.offset]
            tag = header & 0xF
            data_type = SdpDataType(header >> 4)
            self.offset += 1
            
            if tag == 15:  # Extended tag
                tag = self._read_number()
            
            # Process based on data type
            if data_type == SdpDataType.INTEGER_POSITIVE:
                value = self._read_number()
                return tag, value
            elif data_type == SdpDataType.INTEGER_NEGATIVE:
                value = -self._read_number()
                return tag, value
            elif data_type == SdpDataType.FLOAT:
                value = self._read_number().to_bytes(4, 'little')
                value = struct.unpack("<f", value)[0]
                return tag, value
            elif data_type == SdpDataType.DOUBLE:
                value = self._read_number().to_bytes(8, 'little')
                value = struct.unpack("<d", value)[0]
                return tag, value
            elif data_type == SdpDataType.STRING:
                length = self._read_number()
                try:
                    value = self.data[self.offset:self.offset+length].decode('utf-8')
                except UnicodeDecodeError:
                    value = self.data[self.offset:self.offset+length]
                self.offset += length
                return tag, value
            elif data_type == SdpDataType.LIST:
                length = self._read_number()
                value = []
                for _ in range(length):
                    _, item = self._unpack()
                    value.append(item)
                return tag, value
            elif data_type == SdpDataType.DICT:
                length = self._read_number()
                value = {}
                for _ in range(length):
                    _, k = self._unpack()
                    _, v = self._unpack()
                    value[k] = v
                return tag, value
            elif data_type == SdpDataType.STRUCT_BEGIN:
                struct_data = {}
                while True:
                    sub_tag, sub_value = self._unpack()
                    if isinstance(sub_value, SdpDataType) and sub_value == SdpDataType.STRUCT_END:
                        break
                    struct_data[sub_tag] = sub_value
                # Create a new SdpStruct for nested structures
                return tag, SdpStruct(struct_data)
            elif data_type == SdpDataType.STRUCT_END:
                return tag, SdpDataType.STRUCT_END
            else:
                raise SdpException(f"Unknown data type: {data_type}")
        except Exception as e:
            raise SdpException(f"Error unpacking data: {str(e)}")
    
    def __repr__(self):
        return f"SdpStruct({dict(self)})"
    
    def copy(self):
        return SdpStruct(super().copy())
    
    def update(self, other):
        if isinstance(other, SdpStruct):
            super().update(other)
        else:
            super().update(other)
        # Update binary representation
        self._pack_to_binary()


# Helper functions
def repack_sdp(sdp: SdpStruct):
    d = {}
    for k, v in sdp.items():
        d[k] = v
    return SdpStruct(d)

def sdp_to_bytes(data):
    """Convert a dictionary or SdpStruct to binary format"""
    if isinstance(data, SdpStruct):
        return data.data
    else:
        return SdpStruct(data).data

def bytes_to_sdp(data):
    """Convert binary data to an SdpStruct"""
    return SdpStruct(data)

def print_sdp(data):
    """Pretty print an SdpStruct"""
    if isinstance(data, SdpStruct):
        return repr(data)
    else:
        return repr(SdpStruct(data)) 
