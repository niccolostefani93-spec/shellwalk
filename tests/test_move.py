"""POST /api/move: move server files and folders into another directory."""
import os

from test_bootstrap import auth_dir  # noqa: F401  (pytest fixture)
from test_hardening import _local_client


def test_move_single_file(auth_dir, tmp_path):
    src = tmp_path / "a.txt"
    dest = tmp_path / "dest"
    src.write_text("hello")
    dest.mkdir()

    r = _local_client().post("/api/move", json={"paths": [str(src)], "target": str(dest)})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True
    assert body["failed"] == []
    assert body["moved"] == [{
        "from": str(src), "path": str(dest / "a.txt"), "name": "a.txt", "replaced": False,
    }]
    assert not src.exists()
    assert (dest / "a.txt").read_text() == "hello"


def test_move_folder(auth_dir, tmp_path):
    folder = tmp_path / "sub"
    (folder / "nested").mkdir(parents=True)
    (folder / "nested" / "f.txt").write_text("data")
    dest = tmp_path / "dest"
    dest.mkdir()

    r = _local_client().post("/api/move", json={"paths": [str(folder)], "target": str(dest)})
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True
    assert not folder.exists()
    assert (dest / "sub" / "nested" / "f.txt").read_text() == "data"


def test_move_several_at_once(auth_dir, tmp_path):
    a = tmp_path / "a.txt"
    b = tmp_path / "b.txt"
    c = tmp_path / "cdir"
    dest = tmp_path / "dest"
    a.write_text("1")
    b.write_text("2")
    c.mkdir()
    dest.mkdir()

    r = _local_client().post("/api/move", json={
        "paths": [str(a), str(b), str(c)], "target": str(dest)})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True
    assert len(body["moved"]) == 3
    assert body["failed"] == []
    assert (dest / "a.txt").read_text() == "1"
    assert (dest / "b.txt").read_text() == "2"
    assert (dest / "cdir").is_dir()


def test_move_collision_leaves_both_untouched(auth_dir, tmp_path):
    src = tmp_path / "same.txt"
    dest = tmp_path / "dest"
    dest.mkdir()
    existing = dest / "same.txt"
    src.write_text("source")
    existing.write_text("existing")

    r = _local_client().post("/api/move", json={"paths": [str(src)], "target": str(dest)})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is False
    assert body["moved"] == []
    assert body["failed"][0]["error"] == "same.txt already exists there."
    assert src.read_text() == "source"
    assert existing.read_text() == "existing"


def test_move_collision_with_broken_symlink(auth_dir, tmp_path):
    src = tmp_path / "link"
    src.write_text("real file")
    dest = tmp_path / "dest"
    dest.mkdir()
    broken = dest / "link"
    os.symlink(str(tmp_path / "nonexistent"), str(broken))

    r = _local_client().post("/api/move", json={"paths": [str(src)], "target": str(dest)})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is False
    assert body["failed"][0]["error"] == "link already exists there."
    assert src.read_text() == "real file"
    assert broken.is_symlink()


def test_move_folder_into_itself_and_descendant(auth_dir, tmp_path):
    folder = tmp_path / "dir"
    child = folder / "child" / "grandchild"
    child.mkdir(parents=True)
    web = _local_client()

    r_self = web.post("/api/move", json={"paths": [str(folder)], "target": str(folder)})
    assert r_self.status_code == 200, r_self.text
    body_self = r_self.json()
    assert body_self["ok"] is False
    assert body_self["failed"][0]["error"] == "Already in that folder." or (
        body_self["failed"][0]["error"] == "A folder cannot be moved into itself.")

    r_desc = web.post("/api/move", json={"paths": [str(folder)], "target": str(child)})
    assert r_desc.status_code == 200, r_desc.text
    body_desc = r_desc.json()
    assert body_desc["ok"] is False
    assert body_desc["failed"][0]["error"] == "A folder cannot be moved into itself."
    assert folder.is_dir()


def test_move_same_folder(auth_dir, tmp_path):
    src = tmp_path / "a.txt"
    src.write_text("stay")

    r = _local_client().post("/api/move", json={"paths": [str(src)], "target": str(tmp_path)})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is False
    assert body["moved"] == []
    assert body["failed"][0]["error"] == "Already in that folder."
    assert src.read_text() == "stay"


def test_move_symlink_moves_link_not_target(auth_dir, tmp_path):
    target_file = tmp_path / "target.txt"
    target_file.write_text("original")
    link = tmp_path / "my-link"
    os.symlink(str(target_file), str(link))
    dest = tmp_path / "dest"
    dest.mkdir()

    r = _local_client().post("/api/move", json={"paths": [str(link)], "target": str(dest)})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True
    assert not os.path.lexists(link)
    moved_link = dest / "my-link"
    assert moved_link.is_symlink()
    assert os.readlink(moved_link) == str(target_file)
    assert target_file.read_text() == "original"

    # A symlink to a directory is moved as a link, even into the directory it targets.
    dir_link = tmp_path / "dir-link"
    os.symlink(str(dest), str(dir_link))
    r2 = _local_client().post("/api/move", json={"paths": [str(dir_link)], "target": str(dest)})
    assert r2.status_code == 200, r2.text
    assert r2.json()["ok"] is True
    assert not os.path.lexists(dir_link)
    assert (dest / "dir-link").is_symlink()
    assert os.readlink(dest / "dir-link") == str(dest)


def test_move_partial_failure(auth_dir, tmp_path):
    good = tmp_path / "good.txt"
    good.write_text("ok")
    missing = tmp_path / "missing.txt"
    clash = tmp_path / "clash.txt"
    clash.write_text("src")
    dest = tmp_path / "dest"
    dest.mkdir()
    (dest / "clash.txt").write_text("dst")

    r = _local_client().post("/api/move", json={
        "paths": [str(good), str(missing), str(clash)],
        "target": str(dest),
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is False
    assert [m["name"] for m in body["moved"]] == ["good.txt"]
    assert len(body["failed"]) == 2
    assert {f["name"]: f["error"] for f in body["failed"]} == {
        "missing.txt": "No such file.",
        "clash.txt": "clash.txt already exists there.",
    }
    assert not good.exists()
    assert (dest / "good.txt").read_text() == "ok"
    assert clash.read_text() == "src"
    assert (dest / "clash.txt").read_text() == "dst"


def test_move_bad_payloads_400(auth_dir, tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()
    web = _local_client()
    for payload in [
        {},
        {"paths": [], "target": str(dest)},
        {"paths": "not-a-list", "target": str(dest)},
        {"paths": ["relative/path"], "target": str(dest)},
        {"paths": [str(tmp_path / "bad\0name")], "target": str(dest)},
        {"paths": [123], "target": str(dest)},
        {"paths": [str(tmp_path / "a")], "target": ""},
        {"paths": [str(tmp_path / "a")], "target": 123},
        {"paths": [str(tmp_path / "a")], "target": str(dest) + "\0"},
    ]:
        r = web.post("/api/move", json=payload)
        assert r.status_code == 400, f"{payload} -> {r.status_code} {r.text}"

    # Target exists but is a file, not a directory.
    f = tmp_path / "file.txt"
    f.write_text("x")
    r = web.post("/api/move", json={"paths": [str(tmp_path / "a")], "target": str(f)})
    assert r.status_code == 400


def test_move_missing_target(auth_dir, tmp_path):
    src = tmp_path / "a.txt"
    src.write_text("x")
    r = _local_client().post("/api/move", json={
        "paths": [str(src)],
        "target": str(tmp_path / "no-such-dir"),
    })
    assert r.status_code == 404
    assert src.exists()


def test_move_conflict_rename_file_and_folder(auth_dir, tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()
    src_file = tmp_path / "report.txt"
    src_file.write_text("new")
    (dest / "report.txt").write_text("old")
    src_dir = tmp_path / "proj.v1"
    src_dir.mkdir()
    (src_dir / "item.txt").write_text("inside")
    (dest / "proj.v1").mkdir()

    r = _local_client().post("/api/move", json={
        "paths": [str(src_file), str(src_dir)],
        "target": str(dest),
        "on_conflict": "rename",
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True
    assert body["failed"] == []
    assert [m["name"] for m in body["moved"]] == ["report (1).txt", "proj.v1 (1)"]
    assert all(m["replaced"] is False for m in body["moved"])
    assert (dest / "report.txt").read_text() == "old"
    assert (dest / "report (1).txt").read_text() == "new"
    assert (dest / "proj.v1").is_dir()
    assert (dest / "proj.v1 (1)" / "item.txt").read_text() == "inside"


def test_move_conflict_replace_file(auth_dir, tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()
    src = tmp_path / "note.txt"
    src.write_text("updated")
    target_file = dest / "note.txt"
    target_file.write_text("original")

    # First check conflict metadata under default on_conflict="fail".
    r_fail = _local_client().post("/api/move", json={"paths": [str(src)], "target": str(dest)})
    assert r_fail.status_code == 200
    f0 = r_fail.json()["failed"][0]
    assert f0["code"] == "exists"
    assert f0["replaceable"] is True

    r = _local_client().post("/api/move", json={
        "paths": [str(src)], "target": str(dest), "on_conflict": "replace",
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True
    assert body["moved"] == [{
        "from": str(src), "path": str(target_file), "name": "note.txt", "replaced": True,
    }]
    assert not src.exists()
    assert target_file.read_text() == "updated"
    assert [p.name for p in dest.iterdir()] == ["note.txt"]


def test_move_conflict_replace_refused_for_folder(auth_dir, tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()
    src_dir = tmp_path / "box"
    src_dir.mkdir()
    (dest / "box").mkdir()

    r_fail = _local_client().post("/api/move", json={"paths": [str(src_dir)], "target": str(dest)})
    assert r_fail.json()["failed"][0]["code"] == "exists"
    assert r_fail.json()["failed"][0]["replaceable"] is False

    r = _local_client().post("/api/move", json={
        "paths": [str(src_dir)], "target": str(dest), "on_conflict": "replace",
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is False
    assert body["failed"][0]["code"] == "error"
    assert body["failed"][0]["error"] == "A folder cannot be replaced."
    assert src_dir.is_dir()
    assert (dest / "box").is_dir()

    # File onto existing folder is also refused.
    src_file = tmp_path / "dirclash"
    src_file.write_text("file")
    (dest / "dirclash").mkdir()
    r2 = _local_client().post("/api/move", json={
        "paths": [str(src_file)], "target": str(dest), "on_conflict": "replace",
    })
    assert r2.json()["failed"][0]["code"] == "error"
    assert r2.json()["failed"][0]["error"] == "A folder cannot be replaced."
    assert src_file.read_text() == "file"
    assert (dest / "dirclash").is_dir()


def test_move_replace_failure_restores_old_file(auth_dir, tmp_path, monkeypatch):
    import server.main as main_mod

    dest = tmp_path / "dest"
    dest.mkdir()
    src = tmp_path / "data.txt"
    src.write_text("new-content")
    old = dest / "data.txt"
    old.write_text("old-content")

    def boom(s, d):
        # Leave a partial file at destination to verify cleanup too.
        with open(d, "w") as handle:
            handle.write("partial")
        raise RuntimeError("disk boom")

    monkeypatch.setattr(main_mod.shutil, "move", boom)

    r = _local_client().post("/api/move", json={
        "paths": [str(src)], "target": str(dest), "on_conflict": "replace",
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is False
    assert body["moved"] == []
    assert body["failed"][0]["code"] == "error"
    assert "disk boom" in body["failed"][0]["error"]
    assert old.read_text() == "old-content"
    assert src.read_text() == "new-content"
    assert [p.name for p in dest.iterdir()] == ["data.txt"]


def test_copy_file_folder_and_symlink(auth_dir, tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()

    f = tmp_path / "a.txt"
    f.write_text("alpha")

    d = tmp_path / "sub"
    (d / "inner").mkdir(parents=True)
    (d / "inner" / "b.txt").write_text("beta")

    link = tmp_path / "lnk"
    os.symlink(str(f), str(link))

    r = _local_client().post("/api/move", json={
        "paths": [str(f), str(d), str(link)],
        "target": str(dest),
        "mode": "copy",
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True
    assert len(body["moved"]) == 3
    assert f.read_text() == "alpha"
    assert (dest / "a.txt").read_text() == "alpha"
    assert (d / "inner" / "b.txt").read_text() == "beta"
    assert (dest / "sub" / "inner" / "b.txt").read_text() == "beta"
    assert link.is_symlink()
    assert (dest / "lnk").is_symlink()
    assert os.readlink(dest / "lnk") == str(f)


def test_copy_same_folder_conflict_and_rename(auth_dir, tmp_path):
    f = tmp_path / "doc.txt"
    f.write_text("original")
    web = _local_client()

    r_fail = web.post("/api/move", json={
        "paths": [str(f)], "target": str(tmp_path), "mode": "copy",
    })
    assert r_fail.status_code == 200
    f0 = r_fail.json()["failed"][0]
    assert f0["code"] == "exists"
    assert f0["replaceable"] is False

    r_replace = web.post("/api/move", json={
        "paths": [str(f)], "target": str(tmp_path), "mode": "copy", "on_conflict": "replace",
    })
    assert r_replace.status_code == 200
    assert r_replace.json()["failed"][0]["code"] == "error"
    assert r_replace.json()["failed"][0]["error"] == "Already in that folder."
    assert f.read_text() == "original"

    r_rename = web.post("/api/move", json={
        "paths": [str(f)], "target": str(tmp_path), "mode": "copy", "on_conflict": "rename",
    })
    assert r_rename.status_code == 200
    body = r_rename.json()
    assert body["ok"] is True
    assert body["moved"][0]["name"] == "doc (1).txt"
    assert f.read_text() == "original"
    assert (tmp_path / "doc (1).txt").read_text() == "original"


def test_copy_folder_into_itself_refused(auth_dir, tmp_path):
    folder = tmp_path / "dir"
    child = folder / "child"
    child.mkdir(parents=True)

    r = _local_client().post("/api/move", json={
        "paths": [str(folder)], "target": str(child), "mode": "copy",
    })
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False
    assert body["failed"][0]["code"] == "error"
    assert body["failed"][0]["error"] == "A folder cannot be copied into itself."


def test_copy_fifo_refused(auth_dir, tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)

    r = _local_client().post("/api/move", json={
        "paths": [str(fifo)], "target": str(dest), "mode": "copy",
    })
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False
    assert body["failed"][0]["code"] == "error"
    assert body["failed"][0]["error"] == "Not a regular file."
    assert not os.path.lexists(dest / "pipe")


def test_undo_restores_including_after_rename(auth_dir, tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()
    src = tmp_path / "item.txt"
    src.write_text("new-item")
    (dest / "item.txt").write_text("existing")

    web = _local_client()
    r = web.post("/api/move", json={
        "paths": [str(src)], "target": str(dest), "on_conflict": "rename",
    })
    assert r.status_code == 200
    moved_item = r.json()["moved"][0]
    assert moved_item["name"] == "item (1).txt"
    assert not src.exists()

    ru = web.post("/api/move/undo", json={
        "items": [{"from": moved_item["from"], "path": moved_item["path"]}],
    })
    assert ru.status_code == 200, ru.text
    ub = ru.json()
    assert ub["ok"] is True
    assert ub["failed"] == []
    assert ub["moved"][0]["name"] == "item.txt"
    assert src.read_text() == "new-item"
    assert not (dest / "item (1).txt").exists()
    assert (dest / "item.txt").read_text() == "existing"


def test_undo_never_overwrites(auth_dir, tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()
    orig = tmp_path / "a.txt"
    orig.write_text("replacement")
    moved = dest / "a.txt"
    moved.write_text("moved-copy")

    r = _local_client().post("/api/move/undo", json={
        "items": [{"from": str(orig), "path": str(moved)}],
    })
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False
    assert body["moved"] == []
    assert body["failed"][0]["code"] == "exists"
    assert body["failed"][0]["error"] == "a.txt already exists there."
    assert orig.read_text() == "replacement"
    assert moved.read_text() == "moved-copy"


def test_undo_missing_parent(auth_dir, tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()
    moved = dest / "a.txt"
    moved.write_text("stay")
    orig = tmp_path / "gone" / "a.txt"

    r = _local_client().post("/api/move/undo", json={
        "items": [{"from": str(orig), "path": str(moved)}],
    })
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False
    assert body["failed"][0]["code"] == "error"
    assert body["failed"][0]["error"] == "The original folder no longer exists."
    assert moved.read_text() == "stay"


def test_move_and_undo_bad_options_400(auth_dir, tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()
    web = _local_client()
    for bad in [
        {"paths": [str(tmp_path / "a")], "target": str(dest), "mode": "delete"},
        {"paths": [str(tmp_path / "a")], "target": str(dest), "on_conflict": "overwrite"},
        {"paths": [str(tmp_path / "a")], "target": str(dest), "mode": 123},
        {"paths": [str(tmp_path / "a")], "target": str(dest), "on_conflict": None},
    ]:
        r = web.post("/api/move", json=bad)
        assert r.status_code == 400, f"{bad} -> {r.status_code} {r.text}"

    for bad_undo in [
        {},
        {"items": []},
        {"items": "nope"},
        {"items": [{"from": str(tmp_path / "a")}]},
        {"items": [{"from": "relative", "path": str(tmp_path / "b")}]},
        {"items": [{"from": str(tmp_path / "a\0"), "path": str(tmp_path / "b")}]},
    ]:
        r = web.post("/api/move/undo", json=bad_undo)
        assert r.status_code == 400, f"{bad_undo} -> {r.status_code} {r.text}"
