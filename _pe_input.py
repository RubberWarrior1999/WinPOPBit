"""Basic on-disk PE32/PE32+ structure checks before any patching begins."""

import pefile


def validate_pe_input(data, input_path):
    """Check headers and declared raw ranges without changing input bytes.

    This is not signature verification, target-build identification or full
    Windows-loader validation. Parser warnings are not treated as fatal.
    """
    try:
        with pefile.PE(data=bytes(data), fast_load=True) as image:
            optional_start = image.DOS_HEADER.e_lfanew + 24
            optional_size = image.FILE_HEADER.SizeOfOptionalHeader
            optional_end = optional_start + optional_size
            if optional_end > len(data):
                raise pefile.PEFormatError("Truncated optional header")
            minimum = {0x10B: 96, 0x20B: 112}.get(image.OPTIONAL_HEADER.Magic)
            if minimum is None:
                raise pefile.PEFormatError("Expected a PE32 or PE32+ optional header")
            if optional_size < minimum:
                raise pefile.PEFormatError("Optional header is smaller than its fixed fields")
            if image.OPTIONAL_HEADER.NumberOfRvaAndSizes * 8 > optional_size - minimum:
                raise pefile.PEFormatError("Data-directory table exceeds the optional header")
            section_count = image.FILE_HEADER.NumberOfSections
            section_table_end = optional_end + section_count * 40
            if section_table_end > len(data) or len(image.sections) != section_count:
                raise pefile.PEFormatError("Truncated section table")
            headers_size = image.OPTIONAL_HEADER.SizeOfHeaders
            if headers_size < section_table_end or headers_size > len(data):
                raise pefile.PEFormatError("Header size does not cover the headers within the file")
            for section in image.sections:
                if section.SizeOfRawData and section.PointerToRawData + section.SizeOfRawData > len(data):
                    raise pefile.PEFormatError("Section raw data extends beyond the file")
    except pefile.PEFormatError as error:
        print(f"[-] Invalid PE input '{input_path}': {error}")
        return False
    return True
