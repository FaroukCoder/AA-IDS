from evaluation.gpu import GAME_DIRS, LAUNCHER_DIRS, _under


def _game(p):
    return _under(p, GAME_DIRS) and not _under(p, LAUNCHER_DIRS)


def test_games_pause_the_gpu_but_launchers_do_not():
    assert _game(r"E:\SteamLibrary\steamapps\common\Deadlock\game\bin\win64\deadlock.exe")
    assert _game(r"E:\Riot Games\VALORANT\live\VALORANT.exe")
    assert not _game(r"E:\Riot Games\Riot Client\RiotClientServices.exe")
    assert not _game(r"C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe")
    assert not _game(r"C:\Program Files (x86)\Steam\steam.exe")
