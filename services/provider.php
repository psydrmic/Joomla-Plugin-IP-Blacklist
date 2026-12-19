<?php

/**
 * @package     Mbegin.Plugin
 * @subpackage  System.IpBlacklist
 * @license     GNU General Public License version 2 or later
 */

\defined('_JEXEC') or die;

use Joomla\CMS\Extension\PluginInterface;
use Joomla\CMS\Factory;
use Joomla\CMS\Plugin\PluginHelper;
use Joomla\DI\Container;
use Joomla\DI\ServiceProviderInterface;
use Joomla\Event\DispatcherInterface;
use Mbegin\Plugin\System\IpBlacklist\Extension\IpBlacklist;

return new class () implements ServiceProviderInterface {
    public function register(Container $container): void
    {
        $container->set(
            PluginInterface::class,
            function (Container $container) {
                $plugin = new IpBlacklist(
                    $container->get(DispatcherInterface::class),
                    (array) PluginHelper::getPlugin('system', 'ipblacklist')
                );
                $plugin->setApplication(Factory::getApplication());

                return $plugin;
            }
        );
    }
};
