"""Downloads: a folder as a zip, and a multiple selection as one zip."""
import io
import zipfile

from test_bootstrap import auth_dir  # noqa: F401  (pytest fixture)
from test_hardening import _local_client


def _names(response):
    assert response.status_code == 200, response.text
    return sorted(zipfile.ZipFile(io.BytesIO(response.content)).namelist())


def test_folder_downloads_as_zip(auth_dir, tmp_path):
    (tmp_path / "pics").mkdir()
    (tmp_path / "pics" / "a.png").write_bytes(b"png")
    (tmp_path / "pics" / "empty").mkdir()
    r = _local_client().get("/api/download", params={"path": str(tmp_path / "pics")})
    assert _names(r) == ["pics/a.png", "pics/empty/"]


def test_selection_downloads_as_one_zip(auth_dir, tmp_path):
    (tmp_path / "one.txt").write_text("1")
    (tmp_path / "two words.txt").write_text("2")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "deep.txt").write_text("3")
    (tmp_path / "left-out.txt").write_text("x")
    r = _local_client().get("/api/download-many", params=[
        ("dir", str(tmp_path)), ("name", "one.txt"), ("name", "two words.txt"), ("name", "sub")])
    assert _names(r) == ["one.txt", "sub/deep.txt", "two words.txt"]
    assert f"{tmp_path.name} (3 items).zip" in r.headers["content-disposition"].replace("%20", " ")


def test_selection_names_cannot_leave_the_folder(auth_dir, tmp_path):
    (tmp_path / "inner").mkdir()
    web = _local_client()
    for bad in ["../etc", "..", ".", "a/b", ""]:
        r = web.get("/api/download-many", params=[("dir", str(tmp_path / "inner")), ("name", bad)])
        assert r.status_code in (400, 422), bad
    r = web.get("/api/download-many", params=[("dir", str(tmp_path)), ("name", "missing")])
    assert r.status_code == 404
