# Images, sounds and videos

Every image, sound (WAV, MP3…) or video (MP4, AVI…) that reaches a case — the file itself, an
attachment, an archive entry, a resource, Office or PDF media — is checked for a **hidden file or
script**:

- **after the end** (after PNG's `IEND`, JPEG's `FFD9`, a GIF trailer, the declared size of a BMP,
  WEBP, ICO or WAV, the last box of an MP4), as it is or XOR-ed;
- **in what a viewer skips**: the text chunks of a PNG, the comment and the EXIF of a JPEG, the
  comments of a GIF, private blocks, the `free` / `uuid` boxes of an MP4, the ID3 tag of an MP3;
- **between two marks**, anywhere in the file: Base64 or hexadecimal, also backwards or with a
  symbol in place of a letter;
- **compressed without a header** (raw DEFLATE) in one of those texts or blocks, alone or under XOR, also
  after the mark and the length that LausivLoader writes. When its key is only in the loader, it opens if the
  loader is in the same case;
- **in the container of HijackLoader** (IDAT Loader): `IDAT` blocks with its mark, a key and LZNT1, in a
  picture or in a file of any name. The case says which of its modules it has, and the programs in it
  come out. When it does not open, the container is still reported;
- **in the pixels**: bytes read by rows or columns in every channel order or in one channel alone,
  and the low bits (LSB) — as they are, after a length, Base64, compressed, XOR-ed, or encrypted
  with the keys of the .NET assembly or the script that goes with the image, and with the key
  **recovered** from the structure of the file when it is not anywhere. Each size of an icon is
  read, and the lowest bit of the samples of a WAV;
- **as a script** among the data, which a tolerant program finds and runs (`mshta` with an `.mp4`,
  PHP in a `.jpg`).

Only a well-formed file (PE, ELF, ZIP, PDF…) or a script that does something is kept, cut to its
real size, and it is analysed as a nested child. The frames of a video are not decoded: data drawn
in them is not read.

![A PE appended to a logo, XOR-ed](../assets/shots/images/appended.webp){ .shot }

![An ELF hidden in the low bits of a picture](../assets/shots/images/pixels.webp){ .shot }

**QR codes and barcodes** are read in every image: the file itself, Office / OneNote media,
images in PE resources, archive members, base64 `data:` images inside HTML / SVG and the pictures
of an RTF (each becomes an image child). A code that opens a URL is a *QR phishing* finding and
the URL joins the IOCs; PDF pages and email attachments keep their own QR readers.
