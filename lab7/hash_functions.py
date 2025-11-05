import hashlib

class HashGenerator:
    """Utility class for generating hashes"""

    def hash_string(self, text: str, algorithm: str = "sha256") -> str:
        """Hash a string"""
        h = hashlib.new(algorithm)
        h.update(text.encode("utf-8"))
        return h.hexdigest()

    def hash_file(self, file_path: str, algorithm: str = "sha256") -> str:
        """Hash a file"""
        h = hashlib.new(algorithm)
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                h.update(chunk)
        return h.hexdigest()

    def compare_hashes(self, text1: str, text2: str, algorithm: str = "sha256") -> bool:
        """Compare hashes of two strings"""
        return self.hash_string(text1, algorithm) == self.hash_string(text2, algorithm)

    def hash_multiple_algorithms(self, text: str) -> dict:
        """Generate hashes of a string using multiple algorithms"""
        algorithms = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512"]
        return {algo: self.hash_string(text, algo) for algo in algorithms}


def demonstrate_hash_functions():
    """Simple demonstration of hash functions"""
    hasher = HashGenerator()
    text = "HelloWorld123"

    print("=" * 50)
    print("HASH FUNCTIONS DEMONSTRATION")
    print("=" * 50)

    for algo in ["md5", "sha1", "sha256", "sha512"]:
        h = hasher.hash_string(text, algo)
        print(f"{algo.upper():<8} -> {h}")

























