import os

import pytest

from saml2.attribute_converter import ac_factory
from saml2.mdstore import MetadataStore


def full_path(name):
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), name)


ATTRCONV = ac_factory(full_path("attributemaps"))


def load_metadata():
    with open(full_path("metadata.xml"), "rb") as fp:
        return fp.read()


@pytest.fixture
def expected_entities():
    mds = MetadataStore(ATTRCONV, None)
    mds.load("local", full_path("metadata.xml"))
    return list(mds.keys())


@pytest.mark.parametrize("loader", [load_metadata, f"{__name__}.load_metadata"])
def test_load_from_function(loader, expected_entities):
    mds = MetadataStore(ATTRCONV, None)
    mds.load("loader", loader)

    assert expected_entities
    assert list(mds.keys()) == expected_entities


def test_imp_metadata_loader(expected_entities):
    mds = MetadataStore(ATTRCONV, None)
    mds.imp([{"class": "saml2.mdstore.MetaDataLoader", "metadata": [(load_metadata,)]}])

    assert list(mds.keys()) == expected_entities
