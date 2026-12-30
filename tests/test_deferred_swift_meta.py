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

# Critical Swift runtime functions must not be treated as scalar-success fallbacks.
# (They require real ABI-correct implementations; fake metadata pointers are not valid.)
def permits_scalar_for_swift(sym):
    blocked = {
        "_swift_getObjCClassMetadata",
        "_swift_getInitializedObjCClass",
        "_swift_getSingletonMetadata",
        "_swift_getWitnessTable",
    }
    return sym not in blocked

assert not permits_scalar_for_swift("_swift_getSingletonMetadata")
assert not permits_scalar_for_swift("_swift_getWitnessTable")
assert not permits_scalar_for_swift("_swift_getObjCClassMetadata")
assert not permits_scalar_for_swift("_swift_getInitializedObjCClass")
print("ok")
