# RAST (Rusen's Archive & Storage Integrity Toolkit)

## Verifier, Archiver, Dashboard

- - -
## Program Purpose

The core objective of this program is to streamline the processes of archiving
personal data, compressing it, auditing data integrity, and repairing potential
errors. Additionally, it can be use to verification with help of index files
utilized in P2P (peer-to-peer) networks.

- - -
## Operating Principle

To store your data securely and preserve its integrity, the program follows
these steps:

* **Integrity Verification:** The unique digital fingerprints (Hash functions) of
  your files are recorded.
* **Protection:** Following verification, Parchive integrity backups are
  generated to safeguard the data against future corruption.
* **Optimization and Compression:** To optimize disk utilization (I/O) and
  storage (HDD) performance, datasets are archived in the tarball (`.tar`)
  format.
* **Cold Storage Preparation:** Before the archived files are transferred to cold
  storage units or moved via physical disks, the Hash values of all archive
  packages are recalculated, and final integrity backups are generated to
  ensure comprehensive data security.

- - -
## Program Architecture

Designed with a focus on sustainability and modularity, the application
consists of three main sub-programs:

1.  **Integrity Control Module (Verifier):** Generates digital signatures of
    files using hash functions and tests the integrity of existing files to
    detect potential data corruption (**bit-rot**) instantly.
2.  **Archiving Module (tarball):** Converts data into optimized tarball (`.tar`
    ) archives , preparing them for modern compression algorithms (Zstd/LZMA) to maximize disk space savings and I/O performance.
3.  **Graphical User Interface Module (Dashboard):** A user-friendly management
    panel that centralizes and controls the functionalities of the core modules
    and external helper tools.

- - -
## Directory Tree Representation

```
Memory Unit(HDD-SSD)
 │
 ├── archive.sha256      # Hash verification record for the entire package
 ├── archive.par2        # Parchive recovery data for the entire archive
 └── archive.tar.zstd    # Compressed data tarball
     │
     └── archive.tar     # Uncompressed (archived) form of raw data
         │
         └── archive/               # Original file directory
             ├── all_files.sfv      # Unique Hash signature for each internal file
             ├── all_files.par2     # Parchive recovery data
             ├── file1.ext
             ├── file2.ext
             └── file3.ext
             .
             .
             .
```

- - -
# To-Do List

- [ ] Add **SHA3-256** hash algorithm support.
- [ ] Add **Blake3** hash algorithm support.
- [ ] Add **xxhash** hash algorithm family support.
- [ ] Add multiple hash algorithm file(.sfv) read support.
- [ ] Create a **GUI (Dashboard)** that encompasses all sub-programs.
- [ ] Create a custom **tarball archiving** tool.


