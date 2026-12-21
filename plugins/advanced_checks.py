"""Plugin-style advanced checks (loaded if plugin loader is called)."""
from webbugbot.registry import register
from webbugbot.ctx import Context

@register(400)
async def prototype_pollution_plugin(ctx: Context) -> None:
    # already covered in exploit, placeholder for plugin path
    pass

@register(401)
async def smuggling_plugin(ctx: Context) -> None:
    pass
