# Regression: Swift type metadata accessors (Ma/ML/Mp/MR/Md) are classified
# for fake-metadata-pointer return in deferred handling. Other Swift symbols
# (methods, witnesses) must NOT be classified as metadata accessors.
def is_swift_metadata_accessor(sym):
    return sym.startswith("_$s") and sym.endswith(("Ma", "ML", "Mp", "MR", "Md"))

assert is_swift_metadata_accessor("_$s10Foundation3URLVMa")
assert is_swift_metadata_accessor("_$s10Foundation4DataVMa")
assert not is_swift_metadata_accessor("_$s10Foundation3URLV25deletingLastPathComponentACyF")
assert not is_swift_metadata_accessor("_$sSS10FoundationE19_bridgeToObjectiveCSo8NSStringCyF")
assert not is_swift_metadata_accessor("_objc_msgSend")
print("ok")
